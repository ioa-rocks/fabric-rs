//! Readers and background fills pin a hash from open through close.
//! Check that registry under the same lock used to create a new pin.
use super::{
    Downloads,
    partial::{Partial, paths},
};
use crate::vault::blob::Blobs;
use anyhow::{Result, ensure};
use std::{
    collections::BTreeSet,
    fs,
    time::{Duration, SystemTime},
};

const AGE: Duration = Duration::from_secs(7 * 24 * 3600);

impl Downloads {
    pub fn if_idle(&self, hash: &str, remove: impl FnOnce() -> Result<()>) -> Result<bool> {
        let locks = self
            .locks
            .lock()
            .map_err(|_| anyhow::anyhow!("download lock failed"))?;
        if locks.get(hash).is_some_and(|v| v.strong_count() > 0) {
            return Ok(false);
        }
        remove()?;
        Ok(true)
    }

    pub fn sweep(&self, blobs: &Blobs) -> Result<()> {
        let dir = blobs.root.join("partial");
        if !dir.try_exists()? {
            return Ok(());
        }
        ensure!(
            dir.symlink_metadata()?.is_dir(),
            "invalid partial directory"
        );
        let cutoff = SystemTime::now() - AGE;
        let mut hashes = BTreeSet::new();
        for row in fs::read_dir(dir)? {
            let entry = row?;
            let name = entry.file_name();
            if let Some(name) = name.to_str() {
                let hash = name.strip_suffix(".map").unwrap_or(name);
                if blobs.path(hash).is_ok() && entry.file_type()?.is_file() {
                    hashes.insert(hash.to_owned());
                }
            }
        }
        for hash in hashes {
            self.if_idle(&hash, || {
                let (data, map) = paths(blobs, &hash)?;
                for path in [data, map] {
                    if path.try_exists()? && path.metadata()?.modified()? > cutoff {
                        return Ok(());
                    }
                }
                Partial::discard(blobs, &hash)
            })?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sweep_skips_open_and_recent_partials_and_clears_orphans() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let blobs = Blobs::open(dir.path())?;
        let downloads = Downloads::default();
        let hash = blake3::hash(b"test").to_hex();
        let (data, map) = paths(&blobs, &hash)?;
        fs::create_dir(data.parent().unwrap())?;
        fs::write(&data, b"prefix")?;
        fs::write(&map, b"metadata")?;
        let age = |p: &std::path::Path| fs::File::open(p)?.set_modified(SystemTime::UNIX_EPOCH);
        age(&map)?;
        downloads.sweep(&blobs)?;
        assert!(data.exists() && map.exists());
        let pin = downloads.lock(&hash)?;
        age(&data)?;
        downloads.sweep(&blobs)?;
        assert!(data.exists() && map.exists());
        drop(pin);
        downloads.sweep(&blobs)?;
        assert!(!data.exists() && !map.exists());
        fs::write(&map, b"orphan")?;
        age(&map)?;
        downloads.sweep(&blobs)?;
        assert!(!map.exists());
        Ok(())
    }
}
