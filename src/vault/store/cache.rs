//! Build a local least-recently-read list, then recheck it after asking
//! peers. No metadata lock or publication lock spans a network request.
use super::Session;
use crate::vault::peer::Downloads;
use anyhow::{Result, ensure};
use libp2p::PeerId;
use rusqlite::params;
use std::{
    collections::{HashMap, HashSet},
    fs,
    os::unix::fs::MetadataExt,
};

const MINUTE: i64 = 60_000_000_000;
const GRACE: i64 = 30 * MINUTE;

#[derive(Clone)]
pub(in crate::vault) struct Budget {
    pub bucket: String,
    pub keep: i64,
}

#[derive(PartialEq, Eq)]
pub(in crate::vault) struct Candidate {
    pub hash: String,
    size: i64,
    copies: Vec<(u64, u64)>,
    last: i64,
}

pub(in crate::vault) struct Plan {
    pub bytes: i64,
    pub candidates: Vec<Candidate>,
}

impl Session<'_> {
    pub fn can_ask(&self, peer: PeerId, id: &str) -> Result<()> {
        self.allow(id, "blob")?;
        self.peer_may(peer, id, "blob")
    }

    pub fn touch(&self, bucket: &str, hash: &str) -> Result<()> {
        self.db.execute(
            "INSERT INTO cache_reads(bucket,hash,at)
            SELECT ?1,?2,?3 FROM buckets WHERE id=?1 AND mode='cache'
            ON CONFLICT(bucket,hash) DO UPDATE SET at=excluded.at
            WHERE cache_reads.at<=excluded.at-?4 OR cache_reads.at>excluded.at",
            params![bucket, hash, self.now, MINUTE],
        )?;
        Ok(())
    }

    pub fn budgets(&self) -> Result<Vec<Budget>> {
        let mut q = self
            .db
            .prepare("SELECT bucket,keep FROM cache_limits ORDER BY bucket")?;
        Ok(q.query_map([], |r| {
            Ok(Budget {
                bucket: r.get(0)?,
                keep: r.get(1)?,
            })
        })?
        .collect::<Result<_, _>>()?)
    }

    fn read_times(&self, bucket: &str) -> Result<HashMap<String, i64>> {
        let mut q = self
            .db
            .prepare("SELECT hash,at FROM cache_reads WHERE bucket=?1")?;
        Ok(q.query_map([bucket], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<_, _>>()?)
    }

    pub fn cache_plan(&self, budget: &Budget) -> Result<Plan> {
        let limits = self.budgets()?;
        ensure!(
            limits
                .iter()
                .any(|b| b.bucket == budget.bucket && b.keep == budget.keep),
            "budget changed"
        );
        let recent = self.now - GRACE;
        let mut protected = HashSet::new();
        let mut own = None;
        for b in self.all_buckets()? {
            if b.id == budget.bucket {
                ensure!(b.mode == "cache", "placement changed");
                own = Some(self.retained(&b, false)?);
            } else if b.mode != "none" {
                let mut held = self.retained(&b, false)?;
                if b.mode == "cache" && limits.iter().any(|l| l.bucket == b.id) {
                    let times = self.read_times(&b.id)?;
                    held.retain(|h| times.get(h).is_some_and(|&at| at > recent));
                }
                protected.extend(held);
            }
        }
        let reads = self.read_times(&budget.bucket)?;
        let mut plan = Plan {
            bytes: 0,
            candidates: vec![],
        };
        for hash in own.ok_or_else(|| anyhow::anyhow!("unknown budget"))? {
            if protected.contains(&hash) {
                continue;
            }
            let mut copies = vec![];
            let mut newest = None;
            for blobs in self.roots.all() {
                let meta = match blobs.path(&hash)?.symlink_metadata() {
                    Ok(m) => m,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(e) => return Err(e.into()),
                };
                ensure!(meta.is_file(), "invalid cached blob");
                copies.push((meta.dev(), meta.ino()));
                if newest
                    .as_ref()
                    .is_none_or(|m: &fs::Metadata| m.modified().ok() < meta.modified().ok())
                {
                    newest = Some(meta);
                }
            }
            let Some(meta) = newest else { continue };
            let size = i64::try_from(meta.len())?;
            plan.bytes = plan
                .bytes
                .checked_add(size)
                .ok_or_else(|| anyhow::anyhow!("cache size overflow"))?;
            if size == 0 || reads.get(&hash).is_some_and(|&at| at > recent) {
                continue;
            }
            // File mtime orders unread arrivals. Only an actual local read
            // earns the grace period. A peer reading us never calls touch.
            let last = reads.get(&hash).copied().unwrap_or_else(|| {
                meta.mtime()
                    .saturating_mul(1_000_000_000)
                    .saturating_add(meta.mtime_nsec())
            });
            plan.candidates.push(Candidate {
                hash,
                size,
                last,
                copies,
            });
        }
        plan.candidates
            .sort_by(|a, b| (a.last, &a.hash).cmp(&(b.last, &b.hash)));
        Ok(plan)
    }

    // Recompute once per batch under the database transaction. The file
    // lock serializes this final check with quarantine and publication.
    pub fn evict(
        &self,
        budget: &Budget,
        asked: &[Candidate],
        confirmed: HashMap<String, PeerId>,
        downloads: &Downloads,
    ) -> Result<(i64, i64)> {
        let _publication = self.blobs.lock()?;
        let plan = self.cache_plan(budget)?;
        let mut bytes = plan.bytes;
        let current = plan
            .candidates
            .into_iter()
            .map(|c| (c.hash.clone(), c))
            .collect::<HashMap<_, _>>();
        let mut unconfirmed = 0;
        for item in asked {
            if bytes <= budget.keep {
                break;
            }
            let hash = &item.hash;
            if current.get(hash) != Some(item) {
                continue;
            }
            let trusted = confirmed
                .get(hash)
                .is_some_and(|peer| self.peer_may(*peer, &budget.bucket, "blob").is_ok());
            if !trusted {
                unconfirmed += 1;
                continue;
            }
            let dropped = downloads.if_idle(hash, || {
                for blobs in self.roots.all().filter(|b| b.has(hash)) {
                    blobs.forget_tree(hash)?;
                    fs::remove_file(blobs.path(hash)?)?;
                }
                Ok(())
            })?;
            if dropped {
                self.db
                    .execute("DELETE FROM cache_reads WHERE hash=?1", [hash])?;
                self.db.execute(
                    "UPDATE locations SET form='gone',ts=max(ts+1,?3)
                    WHERE hash=?1 AND node=?2 AND form='whole'",
                    params![hash, self.me.peer.to_string(), self.now],
                )?;
                bytes -= item.size;
            }
        }
        if bytes < plan.bytes {
            for blobs in self.roots.all() {
                fs::File::open(&blobs.root)?.sync_all()?;
            }
        }
        Ok((bytes, unconfirmed))
    }

    pub fn report_cache(&self, budget: &Budget, bytes: i64, unconfirmed: i64) -> Result<()> {
        self.db.execute(
            "UPDATE cache_limits SET bytes=?3,unconfirmed=?4 WHERE bucket=?1 AND keep=?2",
            params![
                budget.bucket,
                budget.keep,
                bytes,
                if bytes > budget.keep { unconfirmed } else { 0 }
            ],
        )?;
        Ok(())
    }
}
