//! Immutable whole-file BLAKE3 content. A temporary file is local to
//! the store, so publication is one rename after the last byte is durable.
use super::object::Revision;
use anyhow::{Result, ensure};
use axum::body::Body;
use futures::TryStreamExt;
use std::{
    fs,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
};
use tokio::{fs::File, io::AsyncWriteExt};

#[derive(Clone)]
pub(super) struct Blobs {
    pub root: PathBuf,
    publication: Arc<Mutex<()>>,
    trees: Arc<[Mutex<()>; 16]>,
}

impl Blobs {
    pub fn open(root: &Path) -> Result<Self> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(root)?;
        ensure!(root.symlink_metadata()?.is_dir(), "unexpected blob root");
        Ok(Self {
            publication: Arc::default(),
            trees: Arc::default(),
            root: root.canonicalize()?,
        })
    }

    // Never recreate missing parents on an unmounted disk.
    pub fn ensure_dir(dir: &Path) -> Result<()> {
        if let Err(e) = fs::DirBuilder::new().mode(0o700).create(dir)
            && e.kind() != std::io::ErrorKind::AlreadyExists
        {
            return Err(e.into());
        }
        ensure!(dir.symlink_metadata()?.is_dir(), "invalid Vault directory");
        Ok(())
    }

    pub fn on_disk(&self, root: PathBuf) -> Self {
        Self {
            root,
            ..self.clone()
        }
    }

    pub fn lock(&self) -> Result<MutexGuard<'_, ()>> {
        self.publication
            .lock()
            .map_err(|_| anyhow::anyhow!("blob store unavailable"))
    }

    pub fn path(&self, hash: &str) -> Result<PathBuf> {
        ensure!(
            hash.len() == 64
                && hash
                    .bytes()
                    .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f')),
            "invalid blob hash"
        );
        Ok(self.root.join(hash))
    }

    // A fixed number of stripes bounds lock state even for a very large store.
    pub fn lock_tree(&self, hash: &blake3::Hash) -> Result<MutexGuard<'_, ()>> {
        let stripe = hash.as_bytes()[0] as usize % self.trees.len();
        self.trees[stripe]
            .lock()
            .map_err(|_| anyhow::anyhow!("tree lock failed"))
    }

    pub fn outboards(&self) -> PathBuf {
        self.root.with_file_name("outboard")
    }

    pub fn forget_tree(&self, hash: &str) -> Result<()> {
        let file = self.outboards().join(hash);
        if file.try_exists()? {
            fs::remove_file(file)?;
        }
        Ok(())
    }

    pub fn has(&self, hash: &str) -> bool {
        self.path(hash)
            .is_ok_and(|p| p.symlink_metadata().is_ok_and(|m| m.is_file()))
    }

    // Source and target share a filesystem. Only a fully hashed and
    // synced file reaches the public blob path.
    pub fn publish(&self, source: &Path, hash: &str) -> Result<()> {
        let target = self.path(hash)?;
        let _guard = self.lock()?;
        fs::rename(source, target)?;
        fs::File::open(&self.root)?.sync_all()?;
        let corrupt = self.root.join("corrupt");
        let damaged = corrupt.join(hash);
        if corrupt.symlink_metadata().is_ok_and(|m| m.is_dir()) && damaged.try_exists()? {
            fs::remove_file(damaged)?;
            fs::File::open(corrupt)?.sync_all()?;
        }
        Ok(())
    }

    pub async fn stage(&self, body: Body) -> Result<(Revision, tempfile::TempPath)> {
        let (file, temp) = tempfile::NamedTempFile::new_in(&self.root)?.into_parts();
        let mut out = File::from_std(file);
        let mut chunks = body.into_data_stream();
        let mut hasher = blake3::Hasher::new();
        let mut size = 0;
        while let Some(chunk) = chunks.try_next().await? {
            hasher.update(&chunk);
            size += chunk.len() as u64;
            out.write_all(&chunk).await?;
        }
        out.flush().await?;
        out.sync_all().await?;
        drop(out);
        let blob = hasher.finalize().to_hex().to_string();
        Ok((
            Revision {
                blob,
                size,
                kind: "file".into(),
                ..Default::default()
            },
            temp,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Bytes;

    #[tokio::test]
    async fn aborted_upload_leaves_no_partial_file() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let blobs = Blobs::open(dir.path())?;
        let chunks = [
            Ok(Bytes::from_static(b"partial")),
            Err(std::io::Error::other("broken stream")),
        ];
        assert!(
            blobs
                .stage(Body::from_stream(futures::stream::iter(chunks)))
                .await
                .is_err()
        );
        assert!(dir.path().read_dir()?.next().is_none());
        Ok(())
    }
}
