//! A writable directory is a full placement with a durable per-path
//! baseline. Import before export, and keep file IO outside SQLite.
mod disk;
mod ignore;
mod import;
mod materialize;
mod registry;
mod scan;
mod scrub;
mod watch;
pub(super) use registry::check_overlap;
use watch::Watch;

use super::{Blobs, Bucket, Policy, Roots, Session, Store};
use crate::{
    auth,
    vault::{
        encode,
        object::{Object, Revision, tree::Entry},
    },
};
use anyhow::{Result, ensure};
use disk::{Dir, Stamp};
use rusqlite::params;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    sync::Arc,
};
use tokio::task::spawn_blocking;

struct Folder {
    dir: String,
    id: String,
    token: String,
    policy: Policy,
    blobs: Blobs,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct Tracked {
    object: Object,
    rev: Revision,
    stamp: Stamp,
}

type Manifest = BTreeMap<String, Tracked>;

struct View {
    tracked: Manifest,
    objects: Vec<Object>,
    held: BTreeSet<String>,
    roots: Roots,
    filter: ignore::Filter,
}

impl Tracked {
    fn from_entry(e: &Entry<'_>, stamp: Stamp) -> Self {
        Self {
            object: e.object.clone(),
            rev: e.revision.clone(),
            stamp,
        }
    }

    fn secondary(&self) -> Result<bool> {
        Ok(self.object.head()? != &self.rev)
    }
}

impl Folder {
    fn open(&self) -> Result<Dir> {
        let dir = Dir::open(Path::new(&self.dir))?;
        dir.verify(&self.token)?;
        Ok(dir)
    }

    fn check(&self, s: &Session<'_>) -> Result<Bucket> {
        let b = s.folder_bucket(&self.dir)?;
        s.writable(&b)?;
        s.allow(&b.id, "blob")?;
        ensure!(
            b.id == self.id
                && b.policy == self.policy
                && s.roots.writer(&b.id)?.root == self.blobs.root,
            "folder placement changed"
        );
        Ok(b)
    }
}

impl Session<'_> {
    fn manifest(&self, id: &str) -> Result<Manifest> {
        let mut q = self
            .db
            .prepare("SELECT path,body FROM folder_entries WHERE bucket=?1")?;
        let mut rows = q.query([id])?;
        let mut entries = Manifest::new();
        while let Some(row) = rows.next()? {
            entries.insert(row.get(0)?, auth::decode(&row.get::<_, Vec<u8>>(1)?)?);
        }
        Ok(entries)
    }

    fn save_manifest(&self, id: &str, before: &Manifest, after: &Manifest) -> Result<()> {
        let mut delete = self
            .db
            .prepare("DELETE FROM folder_entries WHERE bucket=?1 AND path=?2")?;
        for name in before.keys().filter(|k| !after.contains_key(*k)) {
            delete.execute(params![id, name])?;
        }
        let mut put = self.db.prepare(
            "INSERT INTO folder_entries VALUES(?1,?2,?3)
            ON CONFLICT(bucket,path) DO UPDATE SET body=excluded.body",
        )?;
        for (name, item) in after {
            if before.get(name) != Some(item) {
                put.execute(params![id, name, encode(item)?])?;
            }
        }
        Ok(())
    }
}

impl Store {
    pub async fn add_folder(&self, bucket: String, dir: String) -> Result<Value> {
        let lock = self.placement_lock.clone().lock_owned().await;
        self.check_mount_path(dir.clone().into()).await?;
        let dir = self
            .run(move |s| s.declare(&bucket, Path::new(&dir)))
            .await?;
        self.reconcile(&dir, lock, Arc::default()).await?;
        self.local(move |s| s.folder_info(&s.folder_bucket(&dir)?, &dir))
            .await
    }

    pub async fn remove_folder(&self, dir: String) -> Result<()> {
        let _lock = self.placement_lock.lock().await;
        self.run(move |s| {
            let b = s.folder_bucket(&dir)?;
            s.db.execute("DELETE FROM folders WHERE bucket=?1", [b.id])?;
            Ok(())
        })
        .await
    }

    pub async fn rescan_folder(&self, dir: String) -> Result<()> {
        let lock = self.placement_lock.clone().lock_owned().await;
        self.reconcile(&dir, lock, Arc::default()).await
    }

    async fn reconcile(
        &self,
        dir: &str,
        lock: tokio::sync::OwnedMutexGuard<()>,
        watch: Arc<Watch>,
    ) -> Result<()> {
        // Dropping an HTTP request must not release the placement lock
        // during a blocking write or before its manifest is committed.
        let store = self.clone();
        let path = dir.to_owned();
        tokio::spawn(async move {
            let _lock = lock;
            store.reconcile_locked(path, watch).await
        })
        .await?
    }

    async fn reconcile_locked(&self, dir: String, watch: Arc<Watch>) -> Result<()> {
        let result = self.pass(dir.clone(), watch).await;
        if let Err(e) = &result {
            let message = format!("{e:#}");
            self.local(move |s| {
                s.db.execute(
                    "UPDATE folders SET error=?2 WHERE dir=?1 AND error<>?2",
                    params![dir, message],
                )?;
                Ok(())
            })
            .await?;
        }
        result
    }

    async fn pass(&self, dir: String, watch: Arc<Watch>) -> Result<()> {
        let (folder, previous) = self
            .local(move |s| {
                ensure!(s.online, "folder scan needs a running node");
                let f = s.folder(dir)?;
                let previous = s.manifest(&f.id)?;
                Ok((f, previous))
            })
            .await?;
        let (folder, walk) =
            spawn_blocking(move || folder.walk(previous, &watch).map(|w| (folder, w))).await??;
        let (folder, view) = self
            .run(move |s| folder.import(s, walk).map(|v| (folder, v)))
            .await?;
        let pin = self.directory.clone();
        let (folder, view, next, result) = spawn_blocking(move || {
            let _pin = pin;
            let mut next = view.tracked.clone();
            let result = view.publish(&folder, &mut next);
            (folder, view, next, result)
        })
        .await?;
        self.local(move |s| {
            folder.check(s)?;
            s.save_manifest(&folder.id, &view.tracked, &next)?;
            s.db.execute(
                "UPDATE folders SET last_scan=?2,ignored=?3,excluded=?4,error='' WHERE bucket=?1",
                params![
                    folder.id,
                    s.now,
                    i64::try_from(view.filter.ignored)?,
                    i64::try_from(view.filter.excluded.len())?
                ],
            )?;
            Ok(())
        })
        .await?;
        result
    }
}
