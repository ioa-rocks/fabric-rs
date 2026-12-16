//! User reads and background replication share one partial file per hash.
//! Serialize a single window, then let queued readers take their turn.
mod activity;
mod partial;
mod reader;
mod remote;
mod replicate;
mod sweep;

use crate::vault::{blob::Blobs, object::Revision, store::Store};
use anyhow::{Context, Result};
use libp2p::PeerId;
use libp2p_stream::Control;
use partial::{Available, Plan};
use std::{
    collections::{HashMap, HashSet},
    ops::Range,
    sync::{Arc, Mutex, Weak},
    time::Duration,
};
use tokio::sync::{Mutex as AsyncMutex, Notify, watch};

const FIRST_WINDOW: u64 = 1 << 20;
const MAX_WINDOW: u64 = 8 << 20;

#[derive(Clone)]
struct Sources {
    links: watch::Receiver<HashSet<PeerId>>,
    control: Control,
}

#[derive(Clone, Default)]
pub(in crate::vault) struct Downloads {
    pub(in crate::vault) activity: activity::Activity,
    sources: Option<Sources>,
    wake: Arc<Notify>,
    cache: Arc<Notify>,
    locks: Arc<Mutex<HashMap<String, Weak<AsyncMutex<()>>>>>,
}

impl Downloads {
    pub(super) fn connect(&mut self, control: Control, links: watch::Receiver<HashSet<PeerId>>) {
        self.sources = Some(Sources { control, links });
    }

    pub fn wake(&self) {
        self.wake.notify_one();
    }

    pub fn enforce(&self) {
        self.cache.notify_one();
    }
    pub async fn cache_changed(&self) {
        self.cache.notified().await;
    }

    fn lock(&self, hash: &str) -> Result<Arc<AsyncMutex<()>>> {
        let mut locks = self
            .locks
            .lock()
            .map_err(|_| anyhow::anyhow!("download lock failed"))?;
        if let Some(lock) = locks.get(hash).and_then(Weak::upgrade) {
            return Ok(lock);
        }
        locks.retain(|_, entry| entry.strong_count() > 0);
        let lock = Arc::new(AsyncMutex::new(()));
        locks.insert(hash.into(), Arc::downgrade(&lock));
        Ok(lock)
    }
}

#[derive(Clone)]
pub(in crate::vault) struct Target {
    pub bucket: String,
    pub hash: String,
    pub background: bool,
    size: Option<u64>,
}

impl Target {
    pub fn new(bucket: String, rev: &Revision, background: bool) -> Self {
        let known = rev.size != 0 || rev.blob == blake3::hash(&[]).to_hex().as_str();
        Self {
            bucket,
            hash: rev.blob.clone(),
            background,
            size: known.then_some(rev.size),
        }
    }
}

pub(in crate::vault) struct Transfer {
    store: Store,
    target: Target,
    window: u64,
    next: Option<u64>,
    preferred: Option<PeerId>,
    lock: Arc<AsyncMutex<()>>,
}

impl Transfer {
    pub fn new(store: Store, target: Target) -> Result<Self> {
        let lock = store.downloads.lock(&target.hash)?;
        Ok(Self {
            store,
            target,
            lock,
            window: FIRST_WINDOW,
            next: None,
            preferred: None,
        })
    }

    async fn fetch(
        &mut self,
        blobs: &Blobs,
        known: Option<u64>,
        range: Range<u64>,
    ) -> Result<remote::Download> {
        let sources = self
            .store
            .downloads
            .sources
            .as_ref()
            .context("content unavailable offline")?;
        let connected = sources.links.borrow().clone();
        let target = self.target.clone();
        let mut peers = self
            .store
            .run(move |s| s.sources(&target, connected))
            .await?;
        peers.sort_by_key(|p| Some(*p) != self.preferred);
        let mut failure = anyhow::anyhow!("no connected Vault holder");
        for peer in peers {
            match self
                .request(sources, peer, blobs, known, range.clone())
                .await
            {
                Ok(download) => {
                    self.preferred = Some(peer);
                    return Ok(download);
                }
                Err(e) => failure = e,
            }
        }
        Err(failure)
    }

    // The first request may wait a long time for a peer to build its
    // tree. Cancel on disconnect, expiry, withdrawn access or placement.
    async fn request(
        &self,
        sources: &Sources,
        peer: PeerId,
        blobs: &Blobs,
        known: Option<u64>,
        range: Range<u64>,
    ) -> Result<remote::Download> {
        let mut links = sources.links.clone();
        let mut ledger = self.store.changes();
        let check = || {
            let target = self.target.clone();
            let root = blobs.root.clone();
            self.store.run(move |s| {
                s.check_download(&target)?;
                anyhow::ensure!(
                    s.roots.writer(&target.bucket)?.root == root,
                    "storage root changed"
                );
                s.peer_may(peer, &target.bucket, "blob")
            })
        };
        let _active = self.store.downloads.activity.start(&self.target.bucket);
        let fetch = remote::fetch(
            sources.control.clone(),
            peer,
            &self.target,
            known,
            range,
            blobs,
        );
        tokio::pin!(fetch);
        loop {
            anyhow::ensure!(
                links.borrow_and_update().contains(&peer),
                "holder disconnected"
            );
            check().await?;
            tokio::select! {
                result=&mut fetch=>{
                    let download=result?;
                    check().await?;
                    return Ok(download)
                }
                change=links.changed()=>{change?;}
                change=ledger.changed()=>{change?;}
                _=tokio::time::sleep(Duration::from_secs(5))=>{}
            }
        }
    }

    async fn window(&mut self, offset: u64) -> Result<Available> {
        let guard = self.lock.clone().lock_owned().await;
        let target = self.target.clone();
        let selected = target.clone();
        let blobs = self
            .store
            .local(move |s| {
                s.check_download(&selected)?;
                match s.roots.locate(&selected.bucket, &selected.hash) {
                    Some(b) => Ok(b.clone()),
                    None => Ok(s.roots.writer(&selected.bucket)?.clone()),
                }
            })
            .await?;
        self.window = if self.next == Some(offset) {
            (self.window * 2).min(MAX_WINDOW)
        } else {
            FIRST_WINDOW
        };
        let limit = self.window;
        let storage = blobs.clone();
        let plan = tokio::task::spawn_blocking(move || {
            partial::Partial::plan(&storage, &target.hash, target.size, offset, limit)
        })
        .await??;
        let result = match plan {
            Plan::Read(available) => available,
            Plan::Fetch(partial, range) => {
                let download = self.fetch(&blobs, partial.size(), range.clone()).await?;
                let hash = self.target.hash.clone();
                let (available, published) = tokio::task::spawn_blocking(move || -> Result<_> {
                    // Keep the lock through publication even if the HTTP client leaves.
                    let _guard = guard;
                    let available = download.save(partial, &blobs, &hash, range.start)?;
                    Ok((available, blobs.has(&hash)))
                })
                .await??;
                if published {
                    self.store.changed.notify_one();
                    self.store.folder_changes.notify_one();
                    self.store.downloads.enforce();
                }
                available
            }
        };
        self.target.size = Some(result.size);
        self.next = Some(result.end);
        Ok(result)
    }
}
