//! Serialize short metadata transactions. File transfer and HTTP never
//! hold the SQLite writer. Resolve permissions again on each operation.
mod cache;
pub(super) use cache::Budget;
mod catalog;
mod disclosure;
mod download;
#[cfg(test)]
mod fixture;
mod folder;
mod held;
mod history;
mod maintenance;
mod mount;
mod objects;
mod peer;
mod project;
mod roots;
pub(super) use roots::Roots;
mod sync;
pub(super) use sync::Snapshot;

use super::{blob::Blobs, bucket::Policy};
use crate::participation::Participation;
use crate::{
    auth::{self, Member},
    mesh::ledger::Ledger,
};
use anyhow::{Context, Result, ensure};
use libp2p::PeerId;
use rusqlite::Connection;
use std::{
    fs::{self, File},
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::Path,
    sync::{Arc, Mutex},
};
use tokio::sync::watch;

#[derive(Debug)]
pub(super) struct Forbidden(pub &'static str);
impl std::fmt::Display for Forbidden {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for Forbidden {}

#[derive(Clone)]
pub(super) struct Store {
    pub directory: Arc<File>,
    mounts: Arc<mount::Registry>,
    generation: Arc<std::sync::atomic::AtomicU64>,
    pub peer_reports: Arc<super::peer::Directory>,
    pub blobs: Blobs,
    pub downloads: super::peer::Downloads,
    pub changed: Arc<tokio::sync::Notify>,
    db: Arc<Mutex<Connection>>,
    pub folder_changes: Arc<tokio::sync::Notify>,
    pub placement_lock: Arc<tokio::sync::Mutex<()>>,
    scrubbing: Arc<tokio::sync::Mutex<()>>,
    pub policy: Arc<Participation>,
    peer: PeerId,
    online: bool,
    ledger: watch::Sender<Arc<Ledger>>,
}

pub(super) struct Session<'a> {
    pub db: &'a Connection,
    mounts: &'a mount::Registry,
    pub peer_reports: &'a super::peer::Directory,
    pub policy: &'a Participation,
    pub me: &'a Member,
    pub ledger: &'a Ledger,
    pub blobs: &'a Blobs,
    pub roots: Roots,
    pub now: i64,
    online: bool,
}

pub(super) struct Bucket {
    pub id: String,
    pub name: String,
    pub policy: Policy,
    pub mode: String,
}

impl Store {
    pub fn open(
        path: &Path,
        ledger: &Ledger,
        peer: PeerId,
        online: bool,
        policy: Participation,
    ) -> Result<Self> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)?;
        let directory = Arc::new(File::open(path)?);
        ensure!(
            directory.metadata()?.mode() & 0o077 == 0,
            "Vault directory must be private"
        );
        directory.try_lock().context("Vault already in use")?;
        let mut db = Connection::open(path.join("vault.sqlite"))?;
        db.execute_batch(include_str!("schema.sql"))?;
        peer::upgrade(&mut db)?;
        disclosure::install(&mut db)?;
        let blobs = Blobs::open(&path.join("blobs"))?;
        Ok(Self {
            directory,
            mounts: Arc::default(),
            generation: Arc::default(),
            peer_reports: Default::default(),
            blobs,
            downloads: Default::default(),
            changed: Arc::default(),
            db: Arc::new(Mutex::new(db)),
            folder_changes: Arc::default(),
            placement_lock: Arc::default(),
            scrubbing: Arc::default(),
            peer,
            policy: Arc::new(policy),
            online,
            ledger: watch::channel(Arc::new(ledger.clone())).0,
        })
    }

    pub fn changes(&self) -> watch::Receiver<Arc<Ledger>> {
        self.ledger.subscribe()
    }

    pub fn refresh(&self, ledger: &Ledger) {
        self.ledger.send_replace(Arc::new(ledger.clone()));
        self.generation
            .fetch_add(1, std::sync::atomic::Ordering::Release);
        self.changed.notify_one();
        self.folder_changes.notify_one();
        self.downloads.wake();
    }

    pub async fn run<T: Send + 'static>(
        &self,
        work: impl FnOnce(&Session<'_>) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        self.transaction(true, work).await
    }

    // Local bookkeeping must not trigger another metadata exchange.
    pub async fn local<T: Send + 'static>(
        &self,
        work: impl FnOnce(&Session<'_>) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        self.transaction(false, work).await
    }

    async fn transaction<T: Send + 'static>(
        &self,
        notify: bool,
        work: impl FnOnce(&Session<'_>) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let store = self.clone();
        tokio::task::spawn_blocking(move || {
            let mut db = store
                .db
                .lock()
                .map_err(|_| anyhow::anyhow!("Vault unavailable"))?;
            let before = db.total_changes();
            let tx = db.transaction()?;
            let ledger = store.ledger.borrow().clone();
            let now = super::nanos()?;
            let members = ledger.live((now / 1_000_000_000) as u64);
            let me = members
                .get(&store.peer)
                .context(Forbidden("local device inactive"))?;
            let session = Session {
                db: &tx,
                mounts: &store.mounts,
                peer_reports: &store.peer_reports,
                me,
                policy: &store.policy,
                ledger: &ledger,
                blobs: &store.blobs,
                roots: Roots::load(&tx, &store.blobs)?,
                now,
                online: store.online,
            };
            let value = work(&session)?;
            tx.commit()?;
            if notify && db.total_changes() != before {
                store
                    .generation
                    .fetch_add(1, std::sync::atomic::Ordering::Release);
                store.changed.notify_one();
                store.folder_changes.notify_one();
                store.downloads.wake();
            }
            Ok(value)
        })
        .await?
    }
}

impl Session<'_> {
    fn allow(&self, id: &str, verb: &str) -> Result<()> {
        ensure!(
            self.policy.access(id).permits(verb),
            Forbidden("denied by local bucket policy")
        );
        self.ledger
            .authorize(
                &self.me.chain,
                &self.me.did,
                "bucket",
                id,
                verb,
                auth::now()?,
            )
            .context(Forbidden("operation outside bucket scope"))
    }

    pub fn writable(&self, b: &Bucket) -> Result<()> {
        ensure!(
            b.mode != "none",
            Forbidden("read-only placement, choose cache or full")
        );
        self.allow(&b.id, "write")
    }
}
pub(super) use catalog::Placement;
pub(super) use objects::Edit;
