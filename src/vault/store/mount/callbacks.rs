//! Translate kernel operations into synchronous requests on one volume.
//! Direct IO keeps the page cache from serving stale peer data.
use super::{FsResult, Volume};
use fuser::*;
use std::{
    ffi::OsStr,
    path::Path,
    sync::atomic::Ordering,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const TTL: Duration = Duration::from_millis(200);
// A reader pins the selected revision. Joining ranges from two
// successive heads could yield bytes belonging to neither file.
const READER: u64 = 1 << 63;
const DIRECT: FopenFlags = FopenFlags::FOPEN_DIRECT_IO;

fn empty(reply: ReplyEmpty, result: FsResult<()>) {
    match result {
        Ok(()) => reply.ok(),
        Err(e) => reply.error(e),
    }
}

fn entry(reply: ReplyEntry, result: FsResult<FileAttr>) {
    match result {
        Ok(attr) => reply.entry(&TTL, &attr, Generation(0)),
        Err(e) => reply.error(e),
    }
}

fn attr(reply: ReplyAttr, result: FsResult<FileAttr>) {
    match result {
        Ok(attr) => reply.attr(&TTL, &attr),
        Err(e) => reply.error(e),
    }
}

fn nanos(time: TimeOrNow) -> FsResult<i64> {
    let t = match time {
        TimeOrNow::SpecificTime(t) => t,
        TimeOrNow::Now => SystemTime::now(),
    };
    let value = match t.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_nanos() as i128,
        Err(e) => -(e.duration().as_nanos() as i128),
    };
    value.try_into().map_err(|_| Errno::EINVAL)
}

impl Filesystem for Volume {
    fn init(&mut self, _: &Request, config: &mut KernelConfig) -> std::io::Result<()> {
        let _ = config.add_capabilities(InitFlags::FUSE_ATOMIC_O_TRUNC);
        Ok(())
    }

    fn destroy(&self) {
        self.alive.store(false, Ordering::Release);
    }

    fn lookup(&self, _: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        entry(
            reply,
            self.with(|s| Ok(s.index.lookup(parent, name)?.attr(s.backend.write))),
        )
    }

    fn getattr(&self, _: &Request, ino: INodeNo, _: Option<FileHandle>, reply: ReplyAttr) {
        attr(
            reply,
            self.with(|s| Ok(s.index.node(ino)?.attr(s.backend.write))),
        )
    }

    fn readdir(
        &self,
        _: &Request,
        ino: INodeNo,
        _: FileHandle,
        offset: u64,
        mut reply: ReplyDirectory,
    ) {
        match self.with(|s| s.index.children(ino)) {
            Err(e) => reply.error(e),
            Ok(entries) => {
                for (i, (id, kind, name)) in entries.into_iter().enumerate().skip(offset as usize) {
                    if reply.add(id, (i + 1) as u64, kind, name) {
                        break;
                    }
                }
                reply.ok()
            }
        }
    }

    fn readlink(&self, _: &Request, ino: INodeNo, reply: ReplyData) {
        match self.with(|s| Ok(s.index.node(ino)?.rev.target.clone())) {
            Ok(t) => reply.data(t.as_bytes()),
            Err(e) => reply.error(e),
        }
    }

    fn open(&self, _: &Request, ino: INodeNo, flags: OpenFlags, _: bool, reply: ReplyOpen) {
        let result = self.with(|s| {
            let node = s.index.node(ino)?;
            if node.rev.kind != "file" {
                return Err(Errno::EISDIR);
            }
            if flags.acc_mode() == OpenAccMode::O_RDONLY {
                s.next_reader += 1;
                let fh = READER | s.next_reader;
                s.readers.insert(fh, node.clone());
                return Ok(FileHandle(fh));
            }
            let truncate = flags.0 & rustix::fs::OFlags::TRUNC.bits() as i32 != 0;
            s.begin(node.clone(), truncate)?;
            Ok(FileHandle(ino.0))
        });
        match result {
            Ok(fh) => reply.opened(fh, DIRECT),
            Err(e) => reply.error(e),
        }
    }

    fn read(
        &self,
        _: &Request,
        ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        size: u32,
        _: OpenFlags,
        _: Option<LockOwner>,
        reply: ReplyData,
    ) {
        match self.with(|s| {
            if fh.0 & READER != 0 {
                let selected = s.readers.get(&fh.0).ok_or(Errno::EBADF)?;
                if selected.object.is_some() {
                    return s.backend.read(selected, offset, size);
                }
            }
            s.read(ino, offset, size)
        }) {
            Ok(bytes) => reply.data(&bytes),
            Err(e) => reply.error(e),
        }
    }

    fn create(
        &self,
        _: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        umask: u32,
        _: i32,
        _: bool,
        _: Owner,
        reply: ReplyCreate,
    ) {
        match self.with(|s| s.create(parent, name, mode & !umask)) {
            Ok(attr) => reply.created(&TTL, &attr, Generation(0), FileHandle(attr.ino.0), DIRECT),
            Err(e) => reply.error(e),
        }
    }

    fn write(
        &self,
        _: &Request,
        ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        data: &[u8],
        _: WriteFlags,
        _: OpenFlags,
        _: Option<LockOwner>,
        reply: ReplyWrite,
    ) {
        if fh.0 & READER != 0 {
            return reply.error(Errno::EBADF);
        }
        match self.with(|s| s.write(ino, offset, data)) {
            Ok(n) => reply.written(n),
            Err(e) => reply.error(e),
        }
    }

    fn flush(&self, _: &Request, ino: INodeNo, fh: FileHandle, _: LockOwner, reply: ReplyEmpty) {
        if fh.0 & READER != 0 {
            return reply.ok();
        }
        empty(reply, self.with(|s| s.flush(ino)))
    }

    fn fsync(&self, _: &Request, ino: INodeNo, fh: FileHandle, _: bool, reply: ReplyEmpty) {
        if fh.0 & READER != 0 {
            return reply.ok();
        }
        empty(reply, self.with(|s| s.sync(ino, false)))
    }

    fn release(
        &self,
        _: &Request,
        ino: INodeNo,
        fh: FileHandle,
        _: OpenFlags,
        _: Option<LockOwner>,
        _: bool,
        reply: ReplyEmpty,
    ) {
        if fh.0 & READER != 0 {
            if let Ok(mut s) = self.state.lock() {
                s.readers.remove(&fh.0);
            }
            return reply.ok();
        }
        // Even a failed refresh must release the writer and retain dirty bytes.
        let result = self.state.lock().map_err(|_| Errno::EIO).and_then(|mut s| {
            if !self.alive.load(Ordering::Acquire) {
                s.writers.remove(&ino);
                return Err(Errno::EIO);
            }
            s.sync(ino, true)
        });
        empty(reply, result)
    }

    fn setattr(
        &self,
        _: &Request,
        ino: INodeNo,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        _: Option<TimeOrNow>,
        mtime: Option<TimeOrNow>,
        _: Option<SystemTime>,
        _: Option<FileHandle>,
        _: Option<SystemTime>,
        _: Option<SystemTime>,
        _: Option<SystemTime>,
        _: Option<BsdFileFlags>,
        _: bool,
        reply: ReplyAttr,
    ) {
        if uid.is_some() || gid.is_some() {
            return reply.error(Errno::EPERM);
        }
        attr(
            reply,
            self.with(|s| s.setattr(ino, size, mode, mtime.map(nanos).transpose()?)),
        )
    }

    fn mkdir(
        &self,
        _: &Request,
        parent: INodeNo,
        name: &OsStr,
        _: u32,
        _: u32,
        _: Owner,
        reply: ReplyEntry,
    ) {
        entry(reply, self.with(|s| s.entry(parent, name, None)))
    }

    fn symlink(
        &self,
        _: &Request,
        parent: INodeNo,
        name: &OsStr,
        target: &Path,
        _: Owner,
        reply: ReplyEntry,
    ) {
        let Some(link) = target.to_str() else {
            return reply.error(Errno::EINVAL);
        };
        entry(
            reply,
            self.with(|s| s.entry(parent, name, Some(link.to_owned()))),
        )
    }

    fn unlink(&self, _: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        empty(reply, self.with(|s| s.remove(parent, name, false)))
    }

    fn rmdir(&self, _: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        empty(reply, self.with(|s| s.remove(parent, name, true)))
    }

    fn rename(
        &self,
        _: &Request,
        parent: INodeNo,
        name: &OsStr,
        newparent: INodeNo,
        newname: &OsStr,
        flags: RenameFlags,
        _: Option<Owner>,
        reply: ReplyEmpty,
    ) {
        empty(
            reply,
            self.with(|s| s.rename(parent, name, newparent, newname, flags)),
        )
    }
}
