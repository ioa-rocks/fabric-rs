//! Check immutable content outside the metadata writer. Group a single
//! directory listing by the first hash byte for restartable background work.
use crate::vault::{
    blob::Blobs,
    store::{Session, Store},
};
use anyhow::{Result, ensure};
use rusqlite::params;
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    fs,
    os::unix::fs::MetadataExt,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::task::spawn_blocking;

const MONTH: i64 = 30 * 24 * 3600 * 1_000_000_000;

#[derive(Default)]
struct Report {
    checked: u64,
    bytes: u64,
    unreadable: u64,
    corrupt: Vec<Value>,
}

impl Session<'_> {
    fn progress(&self) -> Result<(i64, usize)> {
        let (when, shard): (i64, i64) = self.db.query_row(
            "SELECT completed,next_shard FROM scrub_progress WHERE id=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok((when, shard.try_into()?))
    }

    fn resume(&self) -> Result<Option<usize>> {
        let (when, next) = self.progress()?;
        Ok((next != 0 || self.now.saturating_sub(when) >= MONTH).then_some(next))
    }

    fn checkpoint(&self, next: usize) -> Result<()> {
        self.db.execute(
            "UPDATE scrub_progress SET next_shard=?1,
            completed=CASE WHEN ?1=0 THEN ?2 ELSE completed END WHERE id=1",
            params![i64::try_from(next)?, self.now],
        )?;
        Ok(())
    }

    pub(in crate::vault::store) fn scrub_info(&self, running: bool) -> Result<Value> {
        let (completed, next) = self.progress()?;
        let damaged: i64 =
            self.db
                .query_row("SELECT coalesce(sum(damaged),0) FROM folders", [], |r| {
                    r.get(0)
                })?;
        let mut quarantined = 0;
        for blobs in self.roots.all() {
            let path = blobs.root.join("corrupt");
            if path.try_exists()? {
                ensure!(
                    path.symlink_metadata()?.is_dir(),
                    "invalid quarantine directory"
                );
                for entry in fs::read_dir(path)? {
                    let entry = entry?;
                    if entry.file_type()?.is_file()
                        && entry
                            .file_name()
                            .to_str()
                            .is_some_and(|h| self.blobs.path(h).is_ok())
                    {
                        quarantined += 1;
                    }
                }
            }
        }
        Ok(
            json!({"running":running,"completed":completed,"quarantined":quarantined,"next_shard":next,"folder_files":damaged}),
        )
    }
}

impl Store {
    pub fn scrub_running(&self) -> bool {
        self.scrubbing.try_lock().is_err()
    }

    pub async fn scrub(&self, bucket: String) -> Result<Value> {
        self.scan(bucket, false)
            .await?
            .ok_or_else(|| anyhow::anyhow!("scrub already running"))
    }

    pub(super) async fn scrub_due(&self) -> Result<Option<Value>> {
        self.scan(String::new(), true).await
    }

    async fn scan(&self, bucket: String, background: bool) -> Result<Option<Value>> {
        let Ok(permit) = self.scrubbing.clone().try_lock_owned() else {
            return Ok(None);
        };
        let permit = Arc::new(permit);
        let start = if background {
            let Some(start) = self.local(|s| s.resume()).await? else {
                return Ok(None);
            };
            start
        } else {
            0
        };
        let reference = bucket.clone();
        let (stores, filter) = self
            .local(move |s| {
                let filter = if reference.is_empty() {
                    s.all_buckets()?;
                    None
                } else {
                    let b = s.bucket(&reference)?;
                    s.allow(&b.id, "blob")?;
                    Some(s.retained(&b, false)?)
                };
                ensure!(s.roots.complete(), "storage root unavailable");
                Ok((s.roots.all().cloned().collect::<Vec<_>>(), filter))
            })
            .await?;
        let (stores, shards) = spawn_blocking(move || {
            let shards = list(&stores, filter, start)?;
            Ok::<_, anyhow::Error>((stores, shards))
        })
        .await??;
        let mut report = Report::default();
        for (index, entries) in shards.into_iter().enumerate().skip(start) {
            if entries.is_empty() {
                continue;
            }
            for (disk, hash) in entries {
                let blobs = stores[disk].clone();
                let directory = self.directory.clone();
                let pin = permit.clone();
                let (outcome, busy) = spawn_blocking(move || {
                    // Cancellation must not release the scrub and directory
                    // locks while this file is still being checked.
                    let _pin = (pin, directory);
                    let started = Instant::now();
                    let result = inspect(&blobs, &hash);
                    (result, started.elapsed())
                })
                .await?;
                match outcome? {
                    Outcome::Checked(size, damage) => {
                        report.checked += 1;
                        report.bytes += size;
                        if let Some(finding) = damage {
                            report.corrupt.push(finding);
                            self.downloads.wake();
                            self.changed.notify_one();
                        }
                    }
                    Outcome::Unreadable => report.unreadable += 1,
                    Outcome::Gone => (),
                }
                if background && busy > Duration::ZERO {
                    tokio::time::sleep(busy).await;
                }
            }
            if background && index < 255 {
                self.local(move |s| s.checkpoint(index + 1)).await?;
            }
        }
        let (count, folders) = self.scrub_folders(&bucket).await?;
        report.checked += count;
        if bucket.is_empty() {
            self.local(|s| s.checkpoint(0)).await?;
        }
        Ok(Some(
            json!({"bucket":bucket,"folders":folders,"checked":report.checked,"bytes":report.bytes,"corrupt":report.corrupt,"unreadable":report.unreadable}),
        ))
    }
}

type Shard = Vec<(usize, String)>;
fn list(stores: &[Blobs], filter: Option<HashSet<String>>, start: usize) -> Result<Vec<Shard>> {
    let mut shards = vec![vec![]; 256];
    for (disk, blobs) in stores.iter().enumerate() {
        for row in fs::read_dir(&blobs.root)? {
            let entry = row?;
            let name = entry.file_name();
            let Some(hash) = name.to_str() else { continue };
            if blobs.path(hash).is_err() || filter.as_ref().is_some_and(|f| !f.contains(hash)) {
                continue;
            }
            let index = usize::from_str_radix(&hash[..2], 16)?;
            if index >= start && entry.file_type()?.is_file() {
                shards[index].push((disk, hash.to_owned()));
            }
        }
    }
    Ok(shards)
}

enum Outcome {
    Gone,
    Unreadable,
    Checked(u64, Option<Value>),
}

fn inspect(blobs: &Blobs, hash: &str) -> Result<Outcome> {
    let path = blobs.path(hash)?;
    let (meta, actual) = match hash_file(&path) {
        Ok(pair) => pair,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Outcome::Gone),
        Err(_) => return Ok(Outcome::Unreadable),
    };
    if actual.to_hex().as_str() == hash {
        return Ok(Outcome::Checked(meta.len(), None));
    }
    let _lock = blobs.lock()?;
    if !path.try_exists()? {
        return Ok(Outcome::Gone);
    }
    let current = path.symlink_metadata()?;
    if (meta.dev(), meta.ino()) != (current.dev(), current.ino()) {
        return Ok(Outcome::Gone);
    }
    let quarantine = blobs.root.join("corrupt");
    Blobs::ensure_dir(&quarantine)?;
    let target = quarantine.join(hash);
    ensure!(!target.try_exists()?, "quarantine already holds a copy");
    blobs.forget_tree(hash)?;
    fs::rename(path, target)?;
    fs::File::open(quarantine)?.sync_all()?;
    fs::File::open(&blobs.root)?.sync_all()?;
    Ok(Outcome::Checked(
        meta.len(),
        Some(json!({"hash":hash,"store":blobs.root})),
    ))
}

fn hash_file(path: &std::path::Path) -> std::io::Result<(fs::Metadata, blake3::Hash)> {
    let mut file = fs::File::open(path)?;
    let meta = file.metadata()?;
    let mut h = blake3::Hasher::new();
    h.update_reader(&mut file)?;
    Ok((meta, h.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{mesh::ledger::Ledger, vault::store::fixture::device};

    #[tokio::test]
    async fn background_scrub_resumes_only_unfinished_shards_after_reopen() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("vault");
        let mut ledger = Ledger::new("test".into());
        let peer = device(&mut ledger, 1, "*", &["write", "blob"]);
        let store = Store::open(&path, &ledger, peer, true, Default::default())?;
        let earlier = store.blobs.path(&"01".repeat(32))?;
        let later = store.blobs.path(&"f0".repeat(32))?;
        fs::write(&earlier, b"changed after the first shard")?;
        fs::write(&later, b"damage")?;
        store.local(|s| s.checkpoint(128)).await?;
        drop(store);

        let store = Store::open(&path, &ledger, peer, true, Default::default())?;
        let lock = store.scrubbing.lock().await;
        assert!(store.scrub_running());
        assert!(store.scrub_due().await?.is_none());
        assert!(store.scrub(String::new()).await.is_err());
        drop(lock);
        let pass = store.scrub_due().await?.expect("unfinished pass");
        assert_eq!(pass["checked"], 1);
        assert!(earlier.exists() && !later.exists());
        assert!(store.scrub_due().await?.is_none());
        store
            .local(|s| {
                let (when, shard) = s.progress()?;
                assert!(when > 0 && shard == 0);
                assert_eq!(s.scrub_info(false)?["quarantined"], 1);
                s.db.execute("UPDATE scrub_progress SET completed=?1", [s.now - MONTH])?;
                Ok(())
            })
            .await?;
        let next = store.scrub_due().await?.expect("next monthly pass");
        assert_eq!(next["checked"], 1);
        assert!(!earlier.exists());
        Ok(())
    }
}
