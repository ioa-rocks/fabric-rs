//! Declarations survive the process. Only the daemon owns kernel sessions.
//! Placement changes and mount operations share the directory lock.
use super::{Bucket, Session, Store, Volume};
use anyhow::{Context, Result, ensure};
use fuser::{BackgroundSession, Config, MountOption};
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::task::spawn_blocking;

struct Live {
    alive: Arc<AtomicBool>,
    session: BackgroundSession,
}

#[derive(Default)]
pub(in crate::vault::store) struct Registry {
    sessions: Mutex<BTreeMap<String, Result<Live, String>>>,
    stopping: AtomicBool,
}

#[derive(Clone)]
struct Declaration {
    id: String,
    dir: String,
    write: bool,
}

pub(in crate::vault::store) fn outside_mounts(
    db: &Connection,
    path: &Path,
    except: Option<&str>,
) -> Result<()> {
    let mut q = db.prepare("SELECT dir FROM mounts")?;
    for row in q.query_map([], |r| r.get::<_, String>(0))? {
        let dir = row?;
        if Some(dir.as_str()) != except {
            ensure!(
                !path.starts_with(&dir) && !Path::new(&dir).starts_with(path),
                "overlapping mount"
            );
        }
    }
    Ok(())
}

impl Registry {
    fn status(&self, dir: &str) -> (bool, String) {
        let sessions = self.sessions.lock().unwrap();
        match sessions.get(dir) {
            Some(Ok(live)) => (live.alive.load(Ordering::Acquire), String::new()),
            Some(Err(e)) => (false, e.clone()),
            None => (false, String::new()),
        }
    }

    async fn detach(&self, dir: &str) -> Result<()> {
        let live = self.sessions.lock().unwrap().remove(dir);
        if let Some(Ok(live)) = live {
            live.alive.store(false, Ordering::Release);
            spawn_blocking(move || live.session.umount_and_join()).await??;
        }
        Ok(())
    }
}

impl Session<'_> {
    fn declarations(&self) -> Result<Vec<Declaration>> {
        let mut q = self
            .db
            .prepare("SELECT bucket,dir,writable FROM mounts ORDER BY dir")?;
        Ok(q.query_map([], |r| {
            Ok(Declaration {
                id: r.get(0)?,
                dir: r.get(1)?,
                write: r.get(2)?,
            })
        })?
        .collect::<Result<_, _>>()?)
    }

    pub(in crate::vault::store) fn has_writable_mount(&self, id: &str) -> Result<bool> {
        Ok(self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM mounts WHERE bucket=?1 AND writable=1)",
            [id],
            |r| r.get(0),
        )?)
    }

    pub(in crate::vault::store) fn mount_dirs(&self, id: &str) -> Result<Vec<String>> {
        let mut q = self
            .db
            .prepare("SELECT dir FROM mounts WHERE bucket=?1 ORDER BY dir")?;
        Ok(q.query_map([id], |r| r.get(0))?.collect::<Result<_, _>>()?)
    }

    pub(in crate::vault) fn mount_infos(&self) -> Result<Vec<Value>> {
        let mut out = vec![];
        for row in self.declarations()? {
            if let Ok(b) = self.bucket(&row.id) {
                out.push(self.mount_info(&b, &row));
            }
        }
        Ok(out)
    }

    fn mount_info(&self, b: &Bucket, row: &Declaration) -> Value {
        let (mounted, error) = self.mounts.status(&row.dir);
        json!({"dir":row.dir,"bucket":row.id,"name":b.name,"write":row.write,"mounted":mounted,"error":error})
    }

    fn authorize_mount(&self, reference: &str, dir: &str, write: bool) -> Result<Declaration> {
        ensure!(self.online, "mount needs a running node");
        let b = self.bucket(reference)?;
        self.allow(&b.id, "blob")?;
        if write {
            self.writable(&b)?;
        }
        let path = Path::new(dir);
        ensure!(path.is_absolute(), "mount needs an absolute directory");
        outside_mounts(self.db, path, Some(dir))?;
        super::super::folder::check_overlap(self.db, path)?;
        let workspace = self
            .blobs
            .root
            .ancestors()
            .nth(3)
            .context("missing workspace")?;
        for base in self
            .roots
            .private_directories()
            .chain([workspace.to_owned()])
        {
            ensure!(
                !path.starts_with(&base) && !base.starts_with(path),
                "mount overlaps private storage"
            );
        }
        Ok(Declaration {
            id: b.id,
            dir: dir.to_owned(),
            write,
        })
    }
}

impl Store {
    pub fn stop_mounts(&self) {
        self.mounts.stopping.store(true, Ordering::Release);
        let sessions = std::mem::take(&mut *self.mounts.sessions.lock().unwrap());
        for live in sessions.values().flatten() {
            live.alive.store(false, Ordering::Release);
        }
        if !sessions.is_empty() {
            spawn_blocking(move || drop(sessions));
        }
    }

    async fn establish(&self, row: Declaration, create: bool) -> Result<()> {
        let mut store = self.clone();
        // Keep the session owner out of the filesystem's reference graph.
        store.mounts = Arc::default();
        let runtime = tokio::runtime::Handle::current();
        let dir = row.dir.clone();
        let live = spawn_blocking(move || {
            let path = Path::new(&row.dir);
            if create && !path.try_exists()? {
                use std::os::unix::fs::DirBuilderExt;
                ensure!(
                    super::super::roots::destination(path)? == path,
                    "expected canonical mount directory"
                );
                fs::DirBuilder::new()
                    .mode(0o700)
                    .recursive(true)
                    .create(path)?;
            }
            ensure!(
                path.canonicalize()? == path && !path.is_symlink(),
                "expected canonical mount directory"
            );
            ensure!(
                fs::read_dir(path)?.next().is_none(),
                "mount directory must be empty"
            );
            let mut config = Config::default();
            config.mount_options = vec![
                MountOption::FSName("fabric-rs".into()),
                MountOption::NoSuid,
                MountOption::NoDev,
                MountOption::DefaultPermissions,
                MountOption::AutoUnmount,
                if row.write {
                    MountOption::RW
                } else {
                    MountOption::RO
                },
            ];
            let alive = Arc::new(AtomicBool::new(true));
            let volume = Volume::new(store, runtime, row.id, row.write, alive.clone());
            let session = fuser::spawn_mount(volume, path, &config)?;
            Ok::<_, anyhow::Error>(Live { alive, session })
        })
        .await??;
        let mut sessions = self.mounts.sessions.lock().unwrap();
        ensure!(
            !self.mounts.stopping.load(Ordering::Acquire),
            "node stopping"
        );
        sessions.insert(dir, Ok(live));
        Ok(())
    }

    // Canonicalizing an alias can issue requests to one of our own
    // filesystems. Do that before taking the SQLite transaction lock.
    pub(in crate::vault) async fn check_mount_path(&self, path: std::path::PathBuf) -> Result<()> {
        if !path.is_absolute() {
            return Ok(());
        }
        let resolved = spawn_blocking(move || super::super::roots::destination(&path)).await??;
        self.local(move |s| outside_mounts(s.db, &resolved, None))
            .await
    }

    pub async fn add_mount(self, bucket: String, dir: String, write: bool) -> Result<Value> {
        // Finish the operation even if the HTTP client disconnects.
        tokio::spawn(self.add_locked(bucket, dir, write)).await?
    }

    async fn add_locked(self, bucket: String, dir: String, write: bool) -> Result<Value> {
        let _guard = self.placement_lock.lock().await;
        let row = self
            .local(move |s| s.authorize_mount(&bucket, &dir, write))
            .await?;
        self.mounts.detach(&row.dir).await?;
        self.establish(row.clone(), true).await?;
        let path = row.dir.clone();
        let saved = self
            .local(move |s| {
                s.authorize_mount(&row.id, &row.dir, row.write)?;
                s.db.execute(
                    "INSERT INTO mounts(dir,bucket,writable) VALUES(?1,?2,?3)
                 ON CONFLICT(dir) DO UPDATE SET bucket=excluded.bucket,writable=excluded.writable",
                    params![row.dir, row.id, row.write],
                )?;
                Ok(s.mount_info(&s.bucket(&row.id)?, &row))
            })
            .await;
        if saved.is_err() {
            self.mounts.detach(&path).await?;
        }
        saved
    }

    pub async fn remove_mount(self, dir: String) -> Result<()> {
        tokio::spawn(async move {
            let _guard = self.placement_lock.lock().await;
            let path = dir.clone();
            self.local(move |s| {
                ensure!(s.online, "unmount needs a running node");
                ensure!(
                    s.db.execute("DELETE FROM mounts WHERE dir=?1", [path])? == 1,
                    "no mount declared"
                );
                Ok(())
            })
            .await?;
            self.mounts.detach(&dir).await
        })
        .await?
    }

    pub async fn mounts_loop(self) {
        loop {
            {
                let _guard = self.placement_lock.lock().await;
                if let Ok(rows) = self.local(|s| s.declarations()).await {
                    for row in rows {
                        if self.mounts.status(&row.dir).0 {
                            continue;
                        }
                        let dir = row.dir.clone();
                        let _ = self.mounts.detach(&dir).await;
                        let result = async {
                            let row = self
                                .local(move |s| s.authorize_mount(&row.id, &row.dir, row.write))
                                .await?;
                            self.establish(row, false).await
                        }
                        .await;
                        if let Err(e) = result {
                            self.mounts
                                .sessions
                                .lock()
                                .unwrap()
                                .insert(dir, Err(format!("{e:#}")));
                        }
                    }
                }
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    }
}
