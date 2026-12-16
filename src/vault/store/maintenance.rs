//! Reclaim uses the union of all retained hashes. Do not proceed if a
//! single bucket is inaccessible. Scrub hashes outside the writer and
//! checks the inode again before moving any damaged file.
mod schedule;
mod scrub;

use super::{Bucket, Forbidden, Session};
use crate::{
    auth,
    vault::object::{Object, Revision},
};
use anyhow::{Result, ensure};
use rusqlite::params;
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    fs,
    time::{Duration, SystemTime},
};

const GRACE: Duration = Duration::from_secs(3600);

impl Session<'_> {
    pub(super) fn all_buckets(&self) -> Result<Vec<Bucket>> {
        let known: i64 = self
            .db
            .query_row("SELECT count(*) FROM buckets", [], |r| r.get(0))?;
        let buckets = self.catalog(None)?;
        ensure!(
            buckets.len() as i64 == known,
            Forbidden("some buckets are inaccessible")
        );
        for b in &buckets {
            self.allow(&b.id, "blob")?;
        }
        Ok(buckets)
    }

    pub(super) fn retained(&self, b: &Bucket, expire: bool) -> Result<HashSet<String>> {
        let mut live = HashSet::new();
        // Protect both sides of a pending decision, even when the
        // incoming deletion names different or already expired content.
        let mut q = self.db.prepare(
            "SELECT o.body,h.body IS NOT NULL FROM objects o
             LEFT JOIN held h ON o.bucket=h.bucket AND o.id=h.object WHERE o.bucket=?1
             UNION ALL SELECT body,1 FROM held WHERE bucket=?1",
        )?;
        let mut rows = q.query([&b.id])?;
        while let Some(row) = rows.next()? {
            let obj: Object = auth::decode(&row.get::<_, Vec<u8>>(0)?)?;
            obj.head()?;
            let parked: bool = row.get(1)?;
            for h in obj.heads {
                if !h.blob.is_empty()
                    && (parked || !h.deleted || b.policy.trash_live(h.ts, self.now))
                {
                    self.blobs.path(&h.blob)?;
                    live.insert(h.blob);
                }
            }
        }
        let mut q = self
            .db
            .prepare("SELECT replaced,hash,revision FROM versions WHERE bucket=?1")?;
        let mut rows = q.query([&b.id])?;
        let mut expired = vec![];
        while let Some(row) = rows.next()? {
            let at = row.get(0)?;
            let hash: String = row.get(1)?;
            let h: Revision = auth::decode(&row.get::<_, Vec<u8>>(2)?)?;
            ensure!(h.blob == hash, "inconsistent version index");
            if b.policy.version_live(at, self.now) {
                live.insert(hash);
            } else if expire {
                expired.push(at);
            }
        }
        for at in expired {
            self.db.execute(
                "DELETE FROM versions WHERE bucket=?1 AND replaced=?2",
                params![b.id, at],
            )?;
        }
        Ok(live)
    }

    pub fn reclaim(&self, dry: bool) -> Result<Value> {
        // The metadata transaction excludes new references, and publication
        // takes the same short file lock. A staged upload isn't a blob yet.
        let mut live = HashSet::new();
        for b in self.all_buckets()? {
            live.extend(self.retained(&b, !dry)?);
        }
        let _guard = self.blobs.lock()?;
        let cutoff = SystemTime::now() - GRACE;
        let (mut count, mut bytes, mut young) = (0u64, 0u64, 0u64);
        for blobs in self.roots.all() {
            for dir in [&blobs.root, &blobs.root.join("corrupt")] {
                if !dir.try_exists()? {
                    continue;
                }
                ensure!(dir.symlink_metadata()?.is_dir(), "unexpected storage path");
                for row in fs::read_dir(dir)? {
                    let entry = row?;
                    let name = entry.file_name();
                    let Some(hash) = name.to_str() else {
                        continue;
                    };
                    if self.blobs.path(hash).is_err() || live.contains(hash) {
                        continue;
                    }
                    let meta = entry.metadata()?;
                    if !meta.is_file() {
                        continue;
                    }
                    if meta.modified()? > cutoff {
                        young += 1;
                        continue;
                    }
                    if !dry {
                        blobs.forget_tree(hash)?;
                        fs::remove_file(entry.path())?;
                        self.db
                            .execute("DELETE FROM cache_reads WHERE hash=?1", [hash])?;
                    }
                    count += 1;
                    bytes += meta.len();
                }
                if !dry {
                    fs::File::open(dir)?.sync_all()?;
                }
            }
        }
        Ok(json!({"dry_run":dry,"blobs":count,"bytes":bytes,"young":young}))
    }
}
