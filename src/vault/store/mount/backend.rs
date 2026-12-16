//! Cross the thread boundary here. File data uses the same verified
//! range path as the control API, including lazy peer downloads.
use super::{Bucket, FsResult, Node, Object, Session, Store};
use crate::vault::{
    peer::{Target, Transfer},
    store::Forbidden,
};
use anyhow::{Context, Result, ensure};
use axum::body::{Body, to_bytes};
use fuser::Errno;
use tokio::runtime::Handle;

pub(super) struct Backend {
    pub store: Store,
    pub runtime: Handle,
    pub bucket: String,
    pub write: bool,
}

pub(super) fn errno(e: anyhow::Error) -> Errno {
    if e.is::<Forbidden>() {
        return Errno::EACCES;
    }
    if let Some(e) = e.downcast_ref::<std::io::Error>() {
        return Errno::from_i32(e.raw_os_error().unwrap_or(0));
    }
    eprintln!("Vault mount: {e:#}");
    Errno::EIO
}

impl Backend {
    pub fn objects(&self) -> FsResult<Vec<Object>> {
        self.transaction(false, |s, b| s.live_objects(b))
    }

    pub fn transaction<T: Send + 'static>(
        &self,
        write: bool,
        work: impl FnOnce(&Session<'_>, &Bucket) -> Result<T> + Send + 'static,
    ) -> FsResult<T> {
        if write && !self.write {
            return Err(Errno::EROFS);
        }
        let id = self.bucket.clone();
        self.runtime
            .block_on(self.store.run(move |s| {
                let b = s.bucket(&id)?;
                s.allow(&b.id, "blob")?;
                if write {
                    s.writable(&b)?;
                }
                work(s, &b)
            }))
            .map_err(errno)
    }

    pub async fn body(&self, node: &Node, offset: u64, len: u64) -> Result<Body> {
        let id = self.bucket.clone();
        let obj = node.object.as_ref().context("missing file")?.id.clone();
        let hash = node.rev.blob.clone();
        let rev = self
            .store
            .local(move |s| {
                let b = s.bucket(&id)?;
                let (_, rev) = s.content(&b, &obj, &hash)?;
                Ok(rev)
            })
            .await?;
        let mut transfer = Transfer::new(
            self.store.clone(),
            Target::new(self.bucket.clone(), &rev, false),
        )?;
        let size = transfer.size().await?;
        if offset >= size {
            return Ok(Body::empty());
        }
        transfer.body(offset, len.min(size - offset)).await
    }

    pub fn read(&self, node: &Node, offset: u64, size: u32) -> FsResult<Vec<u8>> {
        self.runtime
            .block_on(async {
                let body = self.body(node, offset, size.into()).await?;
                let bytes = to_bytes(body, size as usize).await?;
                Ok(bytes.to_vec())
            })
            .map_err(errno)
    }
}

// Staged content must never silently replace an intervening edit.
pub(super) fn check_current(s: &Session<'_>, b: &Bucket, node: &Node) -> Result<Option<Object>> {
    if let Some(old) = &node.object {
        let now = s.object(b, &old.id, false)?;
        ensure!(
            now.heads == old.heads && now.name == old.name,
            "file changed during edit"
        );
        Ok(Some(now))
    } else {
        let taken: bool = s.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM objects WHERE bucket=?1 AND name=?2 AND deleted=0)",
            rusqlite::params![b.id, node.path],
            |r| r.get(0),
        )?;
        ensure!(!taken, "name already in use");
        Ok(None)
    }
}
