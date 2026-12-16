//! A failed walk never implies deletions. Only a complete snapshot and
//! the original volume marker permit committing local edits.
use super::{
    Dir, Folder, Manifest, Revision, Stamp, Watch,
    disk::{MARKER, regular},
    ignore::Filter,
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Read, Write},
    path::Path,
};
use tempfile::{NamedTempFile, TempPath};

pub(super) struct Change {
    pub stamp: Stamp,
    pub rev: Revision,
    pub staged: Option<TempPath>,
}

pub(super) struct Walk {
    pub previous: Manifest,
    pub seen: BTreeSet<String>,
    pub changed: BTreeMap<String, Change>,
    pub filter: Filter,
}

impl Folder {
    pub fn walk(&self, previous: Manifest, watch: &Watch) -> Result<Walk> {
        let dir = self.open()?;
        let mut walk = Walk {
            previous,
            seen: Default::default(),
            changed: Default::default(),
            filter: Filter::new(&self.policy)?,
        };
        walk.visit(&dir, "", &self.blobs.root, watch)?;
        Ok(walk)
    }
}

impl Walk {
    fn visit(&mut self, dir: &Dir, prefix: &str, storage: &Path, watch: &Watch) -> Result<bool> {
        watch.cover(dir);
        let mut empty = true;
        for entry in fs::read_dir(dir.path())? {
            empty = false;
            let entry = entry?;
            let leaf = entry
                .file_name()
                .into_string()
                .map_err(|_| anyhow::anyhow!("non-UTF-8 file name"))?;
            if leaf == MARKER && prefix.is_empty() {
                continue;
            }
            let name = format!("{prefix}{leaf}");
            let path = entry.path();
            let meta = path.symlink_metadata()?;
            let kind = if meta.is_dir() {
                "dir"
            } else if meta.is_file() {
                "file"
            } else if meta.is_symlink() {
                "symlink"
            } else {
                self.filter.excluded.insert(name);
                continue;
            };
            if self.filter.skip(&name, kind) {
                self.filter.ignored += 1;
                continue;
            }
            crate::vault::check_name(&name)?;
            let stamp = Stamp::from(&meta);
            if kind == "dir" {
                let child = dir.child(&leaf)?;
                if !self.filter.repos && exists(&child.path().join(".git"))? {
                    self.filter.excluded.insert(name);
                    continue;
                }
                let empty = self.visit(&child, &format!("{name}/"), storage, watch)?;
                if !empty && self.previous.get(&name).is_none_or(|p| p.rev.kind != "dir") {
                    continue;
                }
            }
            self.seen.insert(name.clone());
            let old = self.previous.get(&name);
            if old.is_some_and(|p| p.rev.kind == kind && (kind == "dir" || p.stamp == stamp)) {
                continue;
            }
            let mut rev = Revision {
                kind: kind.into(),
                mtime: stamp.mtime,
                ..Default::default()
            };
            let mut staged = None;
            match kind {
                "file" => {
                    rev.mode = stamp.mode & 0o777;
                    rev.size = stamp.size;
                    let (hash, file) = stage(&path, &stamp, storage)?;
                    rev.blob = hash;
                    staged = Some(file);
                }
                "symlink" => {
                    rev.target = fs::read_link(&path)?
                        .to_str()
                        .context("invalid link target")?
                        .to_owned()
                }
                _ => (),
            }
            ensure!(
                Stamp::from(&path.symlink_metadata()?) == stamp,
                "changed during scan: {name}"
            );
            self.changed.insert(name, Change { stamp, rev, staged });
        }
        Ok(empty)
    }
}

fn exists(path: &Path) -> Result<bool> {
    match path.symlink_metadata() {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

fn stage(path: &Path, stamp: &Stamp, storage: &Path) -> Result<(String, TempPath)> {
    let mut file = regular(path)?;
    let before = file.metadata()?;
    ensure!(Stamp::from(&before) == *stamp, "file moved during scan");
    let mut temp = NamedTempFile::new_in(storage)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0; 128 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        temp.write_all(&buf[..n])?;
    }
    let after = file.metadata()?;
    use std::os::unix::fs::MetadataExt;
    ensure!(
        before.ctime() == after.ctime()
            && before.ctime_nsec() == after.ctime_nsec()
            && Stamp::from(&after) == *stamp
            && temp.as_file().metadata()?.len() == stamp.size,
        "file changed during scan"
    );
    temp.as_file().sync_all()?;
    Ok((
        hasher.finalize().to_hex().to_string(),
        temp.into_temp_path(),
    ))
}
