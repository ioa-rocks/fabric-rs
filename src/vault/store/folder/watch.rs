//! Build a fresh set of directory watches as we walk. One event, including
//! queue overflow or unmount, invalidates the snapshot. We never infer
//! individual deletes from events.
use super::{Dir, Store};
use rustix::fs::inotify::{self, CreateFlags, WatchFlags as Flags};
use std::{
    os::fd::OwnedFd,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{io::unix::AsyncFd, time::sleep};

const PERIODIC: Duration = Duration::from_secs(3600);
const DEGRADED: Duration = Duration::from_secs(60);
const RETRY: Duration = Duration::from_secs(5);

#[derive(Default)]
pub(super) struct Watch {
    fd: Option<AsyncFd<OwnedFd>>,
    incomplete: AtomicBool,
}

impl Watch {
    fn new() -> Self {
        let fd = inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK)
            .ok()
            .and_then(|fd| {
                // SAFETY: AsyncFd has sole ownership of the OwnedFd and we
                // never replace it or close its descriptor independently.
                unsafe { AsyncFd::register(fd) }.ok()
            });
        Self {
            fd,
            incomplete: AtomicBool::new(false),
        }
    }

    pub fn cover(&self, dir: &Dir) {
        let Some(fd) = &self.fd else { return };
        if self.incomplete.load(Ordering::Relaxed) {
            return;
        }
        let flags = Flags::ATTRIB
            | Flags::CLOSE_WRITE
            | Flags::CREATE
            | Flags::DELETE
            | Flags::DELETE_SELF
            | Flags::MOVE
            | Flags::MOVE_SELF
            | Flags::MODIFY;
        if inotify::add_watch(fd.get_ref(), dir.path(), flags).is_err() {
            self.incomplete.store(true, Ordering::Relaxed);
        }
    }

    async fn changed(&self) {
        let Some(fd) = &self.fd else {
            return sleep(DEGRADED).await;
        };
        let period = if self.incomplete.load(Ordering::Relaxed) {
            DEGRADED
        } else {
            PERIODIC
        };
        tokio::select! {
            _=sleep(period)=>(),
            event=fd.readable()=>{
                // Coalesce editor save sequences. The next scan replaces
                // this entire descriptor, discarding all queued events.
                sleep(if event.is_ok(){Duration::from_secs(2)}else{RETRY}).await;
            }
        }
    }
}

impl Store {
    pub async fn folders_loop(self) {
        loop {
            let Ok(dirs) = self.local(|s| s.folder_dirs()).await else {
                sleep(RETRY).await;
                continue;
            };
            if dirs.is_empty() {
                self.folder_changes.notified().await;
                continue;
            }
            let watch = Arc::new(Watch::new());
            let mut retry = false;
            for dir in dirs {
                let lock = self.placement_lock.clone().lock_owned().await;
                if self.reconcile(&dir, lock, watch.clone()).await.is_err() {
                    retry = true
                }
            }
            tokio::select! {
                _=watch.changed()=>(),
                _=self.folder_changes.notified()=>sleep(Duration::from_millis(200)).await,
                _=sleep(RETRY),if retry=>(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Result;
    #[tokio::test]
    async fn event_in_nested_directory_invalidates_snapshot() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("child");
        std::fs::create_dir(&path)?;
        let watch = Watch::new();
        watch.cover(&Dir::open(&path)?);
        std::fs::write(path.join("saved"), b"new")?;
        tokio::time::timeout(Duration::from_secs(5), watch.changed()).await?;
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn missing_watcher_retries_in_a_minute() {
        let now = tokio::time::Instant::now();
        Watch::default().changed().await;
        assert_eq!(now.elapsed(), DEGRADED);
    }
}
