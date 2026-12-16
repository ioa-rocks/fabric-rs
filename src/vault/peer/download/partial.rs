//! Partial files contain only checked groups. Store consecutive groups
//! as one extent so an untrusted size never determines an allocation.
//! Sync the data before atomically replacing the map, then check the
//! whole file once more before publishing it.
#[cfg(test)]
mod tests;

use super::super::bao::GROUP;
use crate::vault::blob::Blobs;
use anyhow::{Context, Result, ensure};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::Write,
    ops::Range,
    os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

#[derive(Default)]
pub(super) struct Partial {
    size: Option<u64>,
    spans: BTreeMap<u64, u64>,
}

pub(super) struct Available {
    pub file: File,
    pub end: u64,
    pub size: u64,
}

pub(super) enum Plan {
    Read(Available),
    Fetch(Partial, Range<u64>),
}

pub(super) fn paths(blobs: &Blobs, hash: &str) -> Result<(PathBuf, PathBuf)> {
    blobs.path(hash)?;
    let dir = blobs.root.join("partial");
    let data = dir.join(hash);
    let map = data.with_extension("map");
    // Check each entry independently, including orphaned data without a map.
    for path in [&dir, &data, &map] {
        match path.symlink_metadata() {
            Ok(meta) => ensure!(
                if path == &dir {
                    meta.is_dir()
                } else {
                    meta.is_file()
                },
                "invalid partial path"
            ),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
        }
    }
    Ok((data, map))
}

impl Partial {
    fn load(data: &Path, map: &Path, hash: &str) -> Result<Option<Self>> {
        if !data.try_exists()? || !map.try_exists()? {
            return Ok(None);
        }
        let meta = data.symlink_metadata()?;
        let index = map.symlink_metadata()?;
        ensure!(meta.is_file() && index.is_file(), "invalid partial file");
        ensure!(index.len() <= 32 << 20, "partial map too large");
        let raw = fs::read(map)?;
        let (body, digest) = raw.split_at(raw.len().saturating_sub(32));
        if body.len() < 16
            || body.len() % 16 != 0
            || blake3::Hasher::new()
                .update(hash.as_bytes())
                .update(body)
                .finalize()
                .as_bytes()
                != digest
        {
            return Ok(None);
        }
        let numbers = |pair: &[u8]| {
            (
                u64::from_le_bytes(pair[..8].try_into().unwrap()),
                u64::from_le_bytes(pair[8..16].try_into().unwrap()),
            )
        };
        let (size, inode) = numbers(body);
        if inode != meta.ino() || size > i64::MAX as u64 {
            return Ok(None);
        }
        let mut spans = BTreeMap::new();
        let mut last = 0;
        for pair in body[16..].chunks_exact(16) {
            let (start, end) = numbers(pair);
            if start < last
                || start >= end
                || end > size
                || end > meta.len()
                || !start.is_multiple_of(GROUP)
                || !(end == size || end.is_multiple_of(GROUP))
            {
                return Ok(None);
            }
            last = end;
            spans.insert(start, end);
        }
        Ok(Some(Self {
            size: Some(size),
            spans,
        }))
    }

    pub fn plan(
        blobs: &Blobs,
        hash: &str,
        known: Option<u64>,
        offset: u64,
        window: u64,
    ) -> Result<Plan> {
        let path = blobs.path(hash)?;
        if path.try_exists()? {
            ensure!(path.symlink_metadata()?.is_file(), "invalid blob file");
            let file = File::open(path)?;
            let size = file.metadata()?.len();
            ensure!(known.is_none_or(|n| n == size), "blob size mismatch");
            return Ok(Plan::Read(Available {
                file,
                end: size,
                size,
            }));
        }
        let (data, map) = paths(blobs, hash)?;
        let mut partial = Self::load(&data, &map, hash)?.unwrap_or_default();
        if known.is_some() && partial.size != known {
            partial = Self {
                size: known,
                ..Default::default()
            };
        }
        if let Some(size) = partial.size {
            ensure!(offset < size || offset == 0, "range starts past end");
            if let Some((_, &end)) = partial.spans.range(..=offset).next_back()
                && offset < end
            {
                let file = File::open(data)?;
                let now = std::time::SystemTime::now();
                if file.metadata()?.modified()? < now - std::time::Duration::from_secs(3600) {
                    file.set_modified(now)?;
                }
                return Ok(Plan::Read(Available { file, end, size }));
            }
        }
        let start = offset / GROUP * GROUP;
        let mut end = start.saturating_add(window);
        if let Some(size) = partial.size {
            end = end.min(size);
        }
        if let Some((&next, _)) = partial.spans.range(start..).next() {
            end = end.min(next);
        }
        Ok(Plan::Fetch(partial, start..end))
    }

    pub fn size(&self) -> Option<u64> {
        self.size
    }

    fn save(&self, map: &Path, hash: &str, file: &File, size: u64) -> Result<()> {
        let dir = map.parent().context("invalid partial path")?;
        let mut raw = Vec::new();
        raw.extend(size.to_le_bytes());
        raw.extend(file.metadata()?.ino().to_le_bytes());
        for (start, end) in &self.spans {
            raw.extend(start.to_le_bytes());
            raw.extend(end.to_le_bytes());
        }
        let digest = blake3::Hasher::new()
            .update(hash.as_bytes())
            .update(&raw)
            .finalize();
        let mut temp = tempfile::NamedTempFile::new_in(dir)?;
        temp.write_all(&raw)?;
        temp.write_all(digest.as_bytes())?;
        temp.as_file().sync_all()?;
        temp.persist(map)?;
        File::open(dir)?.sync_all()?;
        Ok(())
    }

    pub fn append(
        mut self,
        blobs: &Blobs,
        hash: &str,
        size: u64,
        start: u64,
        bytes: &[u8],
    ) -> Result<Available> {
        let mut end = start
            .checked_add(bytes.len() as u64)
            .context("range overflow")?;
        ensure!(
            self.size.is_none_or(|n| n == size) && end <= size,
            "size changed"
        );
        ensure!(
            start.is_multiple_of(GROUP) && (end == size || end.is_multiple_of(GROUP)),
            "incomplete group"
        );
        ensure!(!bytes.is_empty() || size == 0, "empty transfer");
        let (data, map) = paths(blobs, hash)?;
        let dir = data.parent().context("invalid partial path")?;
        Blobs::ensure_dir(dir)?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&data)?;
        file.write_all_at(bytes, start)?;
        let mut first = start;
        if let Some((&prev, &until)) = self.spans.range(..start).next_back()
            && until == start
        {
            first = prev;
            self.spans.remove(&prev);
        }
        if let Some(next) = self.spans.remove(&end) {
            end = next;
        }
        self.spans.insert(first, end);
        if first == 0 && end == size {
            file.set_len(size)?;
            file.sync_all()?;
            let mut h = blake3::Hasher::new();
            h.update_reader(&file)?;
            if h.finalize().to_hex().as_str() != hash {
                Self::discard(blobs, hash)?;
                anyhow::bail!("completed file failed BLAKE3 check");
            }
            blobs.publish(&data, hash)?;
            if map.try_exists()? {
                fs::remove_file(map)?;
            }
            File::open(dir)?.sync_all()?;
        } else {
            file.sync_all()?;
            self.save(&map, hash, &file, size)?;
        }
        Ok(Available { file, end, size })
    }

    pub fn discard(blobs: &Blobs, hash: &str) -> Result<()> {
        let (data, map) = paths(blobs, hash)?;
        for path in [map, data] {
            if path.try_exists()? {
                fs::remove_file(path)?;
            }
        }
        Ok(())
    }
}
