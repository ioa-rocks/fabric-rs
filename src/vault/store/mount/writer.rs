//! A writable open owns a private staging file. A duplicated descriptor
//! may flush early, so only fsync and final release publish the bytes.
use super::{
    Backend, FsResult, Node, Object, Revision, State,
    backend::{check_current, errno},
};
use crate::vault::{blob::Blobs, nanos};
use anyhow::ensure;
use axum::body::Body;
use fuser::{Errno, INodeNo};
use futures::TryStreamExt;
use std::{
    fs::{self, File},
    io::{Seek, Write},
    os::unix::fs::FileExt,
    path::{Path, PathBuf},
};
use tokio_util::io::ReaderStream;

pub(super) struct Writer {
    pub node: Node,
    file: File,
    path: PathBuf,
    dirty: bool,
    pub unlinked: bool,
}

impl Drop for Writer {
    fn drop(&mut self) {
        if self.dirty && !self.unlinked {
            eprintln!(
                "Vault mount: unpublished {} saved at {}",
                self.node.path,
                self.path.display()
            );
        } else {
            let _ = fs::remove_file(&self.path);
        }
    }
}

impl Writer {
    fn start(backend: &Backend, mut node: Node, truncate: bool) -> FsResult<Self> {
        if node.secondary {
            return Err(Errno::EPERM);
        }
        let expected = node.clone();
        backend.transaction(true, move |s, b| {
            check_current(s, b, &expected)?;
            s.roots.writer(&b.id)?;
            Ok(())
        })?;
        let stage = backend.store.blobs.root.with_file_name("mount");
        Blobs::ensure_dir(&stage).map_err(errno)?;
        let dir = stage.join("unpublished");
        Blobs::ensure_dir(&dir).map_err(errno)?;
        let name = Path::new(&node.path)
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or(Errno::EINVAL)?;
        let prefix: String = name.chars().take(40).collect();
        let mut temp = tempfile::Builder::new()
            .prefix(&format!("{prefix}-"))
            .tempfile_in(dir)?;
        let fresh = node.object.is_none();
        if !fresh && !truncate {
            backend
                .runtime
                .block_on(async {
                    let mut stream = backend.body(&node, 0, u64::MAX).await?.into_data_stream();
                    let mut hash = blake3::Hasher::new();
                    while let Some(bytes) = stream.try_next().await? {
                        hash.update(&bytes);
                        temp.write_all(&bytes)?;
                    }
                    ensure!(
                        hash.finalize().to_hex().as_str() == node.rev.blob,
                        "wrong hash for staged file"
                    );
                    Ok::<_, anyhow::Error>(())
                })
                .map_err(errno)?;
        }
        let (file, path) = temp.keep().map_err(|e| Errno::from(e.error))?;
        node.rev.size = file.metadata()?.len();
        if truncate || fresh {
            node.rev.mtime = nanos().map_err(errno)?;
        }
        Ok(Self {
            node,
            file,
            path,
            dirty: fresh || truncate,
            unlinked: false,
        })
    }

    pub fn read(&self, offset: u64, len: u32) -> FsResult<Vec<u8>> {
        let mut bytes = vec![0; len as usize];
        let n = self.file.read_at(&mut bytes, offset)?;
        bytes.truncate(n);
        Ok(bytes)
    }

    pub fn change(
        &mut self,
        size: Option<u64>,
        mode: Option<u32>,
        mtime: Option<i64>,
    ) -> FsResult<()> {
        if let Some(size) = size {
            self.file.set_len(size)?;
            self.node.rev.size = size;
            self.node.rev.mtime = nanos().map_err(errno)?;
        }
        if let Some(mode) = mode {
            self.node.rev.mode = mode & 0o777
        }
        if let Some(mtime) = mtime {
            self.node.rev.mtime = mtime
        }
        self.dirty = true;
        Ok(())
    }

    fn flush(&self, backend: &Backend) -> FsResult<()> {
        if !self.dirty || self.unlinked {
            return Ok(());
        }
        self.file.sync_all()?;
        let expected = self.node.clone();
        backend.transaction(true, move |s, b| {
            check_current(s, b, &expected)?;
            s.roots.writer(&b.id)?;
            Ok(())
        })
    }

    fn publish(&mut self, backend: &Backend) -> FsResult<()> {
        if !self.dirty || self.unlinked {
            return Ok(());
        }
        self.file.sync_all()?;
        let blobs = backend.transaction(true, |s, b| Ok(s.roots.writer(&b.id)?.clone()))?;
        self.file.rewind()?;
        let stream = ReaderStream::new(tokio::fs::File::from_std(self.file.try_clone()?));
        let (content, temp) = backend
            .runtime
            .block_on(blobs.stage(Body::from_stream(stream)))
            .map_err(errno)?;
        let node = self.node.clone();
        let saved = backend.transaction(true, move |s, b| {
            let old = check_current(s, b, &node)?;
            s.publish_upload(&b.id, &blobs, &temp, &content.blob)?;
            let rev = Revision {
                mode: node.rev.mode,
                mtime: node.rev.mtime,
                ..content
            };
            if let Some(mut obj) = old {
                let prior = obj.clone();
                obj.revise(rev, &s.me.did, s.now)?;
                s.record_versions(b, &prior, &obj)?;
                s.save(b, &obj)?;
                Ok(obj)
            } else {
                let obj = Object::new(node.path, rev, &s.me.did, s.now)?;
                s.save(b, &obj)?;
                Ok(obj)
            }
        })?;
        self.node.rev = saved.head().map_err(errno)?.clone();
        self.node.object = Some(saved);
        self.dirty = false;
        Ok(())
    }
}

impl State {
    pub fn begin(&mut self, node: Node, truncate: bool) -> FsResult<()> {
        if self.writers.contains_key(&node.ino) {
            return Err(Errno::EBUSY);
        }
        let writer = Writer::start(&self.backend, node, truncate)?;
        self.index.insert(writer.node.clone());
        self.writers.insert(writer.node.ino, writer);
        Ok(())
    }

    pub fn read(&self, ino: INodeNo, offset: u64, len: u32) -> FsResult<Vec<u8>> {
        if let Some(w) = self.writers.get(&ino) {
            self.backend.transaction(false, |_, _| Ok(()))?;
            return w.read(offset, len);
        }
        self.backend.read(self.index.node(ino)?, offset, len)
    }

    pub fn write(&mut self, ino: INodeNo, offset: u64, data: &[u8]) -> FsResult<u32> {
        let w = self.writers.get_mut(&ino).ok_or(Errno::EBADF)?;
        self.backend.transaction(true, |_, _| Ok(()))?;
        let n = w.file.write_at(data, offset)?;
        w.dirty = true;
        w.node.rev.size = w.file.metadata()?.len();
        w.node.rev.mtime = nanos().map_err(errno)?;
        if !w.unlinked {
            self.index.insert(w.node.clone());
        }
        Ok(n as u32)
    }

    pub fn flush(&self, ino: INodeNo) -> FsResult<()> {
        self.writers
            .get(&ino)
            .ok_or(Errno::EBADF)?
            .flush(&self.backend)
    }

    pub fn sync(&mut self, ino: INodeNo, close: bool) -> FsResult<()> {
        let writer = self.writers.get_mut(&ino).ok_or(Errno::EBADF)?;
        let result = writer.publish(&self.backend);
        if let Some(obj) = &writer.node.object {
            self.index.bind(obj.id.clone(), ino);
        }
        if close {
            self.writers.remove(&ino);
            self.index.invalidate();
        }
        result
    }
}
