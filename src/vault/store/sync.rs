//! The catalog is signed by the owner. Object edits require the sender's
//! write admission. Location hints never authorize access or eviction.
use super::{Bucket, Policy, Session};
use crate::vault::{bucket, object::Object};
use anyhow::{Result, ensure};
use libp2p::PeerId;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;
use std::collections::{BTreeMap, BTreeSet};

// Go writes null for nil slices, even when the surrounding map is present.
#[derive(Serialize, Deserialize)]
pub(in crate::vault) struct Snapshot {
    pub buckets: Option<Vec<Batch>>,
}

#[derive(Serialize, Deserialize)]
pub(in crate::vault) struct Batch {
    genesis: ByteBuf,
    policy: ByteBuf,
    objects: Option<Vec<ByteBuf>>,
    locations: Option<Vec<Location>>,
}

#[derive(Serialize, Deserialize)]
struct Location {
    blob: String,
    node: String,
    form: String,
    ts: i64,
}

impl Session<'_> {
    pub fn snapshot(&self, peer: PeerId) -> Result<Snapshot> {
        let mut buckets = vec![];
        for b in self.catalog(None)? {
            if !self.policy.shares(&b.id, peer) || self.peer_may(peer, &b.id, "sync").is_err() {
                continue;
            }
            let (genesis, policy) = self.signed(&b)?;
            let mut query = self
                .db
                .prepare("SELECT body FROM objects WHERE bucket=?1 ORDER BY id")?;
            let objects = query
                .query_map([&b.id], |row| row.get::<_, Vec<u8>>(0).map(ByteBuf::from))?
                .collect::<Result<Vec<_>, _>>()?;
            buckets.push(Batch {
                genesis: genesis.into(),
                policy: policy.into(),
                objects: Some(objects),
                locations: Some(self.locations(&b, peer)?),
            });
        }
        Ok(Snapshot {
            buckets: Some(buckets),
        })
    }

    // Publish our own observations. A prior claim is withdrawn explicitly
    // even after scrub or reclaim has removed the last local copy.
    fn locations(&self, b: &Bucket, peer: PeerId) -> Result<Vec<Location>> {
        if self.allow(&b.id, "blob").is_err() {
            return Ok(vec![]);
        }
        let node = self.me.peer.to_string();
        let mut query = self.db.prepare(
            "SELECT DISTINCT hash FROM head_refs WHERE bucket=?1
             UNION SELECT hash FROM locations WHERE bucket=?1 AND node=?2",
        )?;
        let hashes = query
            .query_map(params![b.id, node], |r| r.get::<_, String>(0))?
            .collect::<Result<BTreeSet<_>, _>>()?;
        for hash in hashes {
            let form = if self.roots.has(&hash) {
                "whole"
            } else {
                "gone"
            };
            self.db.execute(
                "INSERT INTO locations(bucket,hash,node,form,ts)
                 SELECT ?1,?2,?3,?4,?5 WHERE ?4='whole' OR EXISTS(
                     SELECT 1 FROM locations WHERE bucket=?1 AND hash=?2 AND node=?3)
                 ON CONFLICT(bucket,hash,node) DO UPDATE SET form=excluded.form,
                     ts=max(locations.ts+1,excluded.ts) WHERE locations.form<>excluded.form",
                params![b.id, hash, node, form, self.now],
            )?;
        }
        let mut query = self.db.prepare(
            "SELECT hash,node,form,ts FROM locations WHERE bucket=?1 AND node=?2 ORDER BY hash",
        )?;
        let rows = query.query_map(params![b.id, node], |r| {
            Ok(Location {
                blob: r.get(0)?,
                node: r.get(1)?,
                form: r.get(2)?,
                ts: r.get(3)?,
            })
        })?;
        let mut visible = vec![];
        for row in rows {
            let location = row?;
            if self.may_disclose(peer, &location.blob)? {
                visible.push(location);
            }
        }
        Ok(visible)
    }

    pub fn receive(&self, peer: PeerId, batch: Batch) -> Result<()> {
        let (id, name) = bucket::verify(&batch.genesis, self.ledger)?;
        // Other clients send all visible buckets even when we opted out.
        if !self.policy.accepts(&id, peer) {
            return Ok(());
        }
        self.allow(&id, "sync")?;
        self.peer_may(peer, &id, "sync")?;
        // An untimed retired policy can only accompany edits if its
        // exact bytes were already accepted in the local catalog.
        let local: Option<(Vec<u8>, Vec<u8>)> = self
            .db
            .query_row(
                "SELECT genesis,policy FROM buckets WHERE id=?1",
                [&id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let same = local
            .as_ref()
            .is_some_and(|(_, p)| p.as_slice() == batch.policy.as_ref());
        let policy = Policy::verify(&batch.policy, self.ledger, &id, same)?;
        if let Some((genesis, old)) = local {
            match self.verify_cached(&id, &genesis, &old) {
                Err(e) if e.is::<crate::authority::history::Retired>() => {
                    // Replace both blocked records together.
                    self.db.execute(
                        "UPDATE buckets SET genesis=?2,policy=?3 WHERE id=?1",
                        params![id, batch.genesis.as_ref(), batch.policy.as_ref()],
                    )?;
                }
                Err(e) => return Err(e),
                Ok(_) => {
                    // The ID commits to the exact genesis. Propagate a new
                    // endorsement without rolling back a newer local policy.
                    if genesis.as_slice() != batch.genesis.as_ref()
                        && bucket::signed_by_current(&batch.genesis, self.ledger)?
                    {
                        self.db.execute(
                            "UPDATE buckets SET genesis=?2 WHERE id=?1",
                            params![id, batch.genesis.as_ref()],
                        )?;
                    }
                }
            }
        }
        self.db.execute(
            "INSERT INTO buckets(id,circle,name,genesis,policy,mode)
             VALUES(?1,?2,?3,?4,?5,'none') ON CONFLICT(id) DO NOTHING",
            params![
                id,
                self.ledger.root,
                name,
                batch.genesis.as_ref(),
                batch.policy.as_ref()
            ],
        )?;
        let mut b = self.bucket(&id)?;
        ensure!(b.id == id, "wrong bucket");
        if policy.version > b.policy.version {
            b.policy = self.accept_policy(&b, &batch.policy)?;
        }
        let sender = peer.to_string();
        if self.peer_may(peer, &id, "write").is_ok() {
            let mut objects = BTreeMap::new();
            for raw in batch.objects.unwrap_or_default() {
                let obj = Object::incoming(&raw)?;
                ensure!(
                    objects.insert(obj.id.clone(), obj).is_none(),
                    "duplicate object in snapshot"
                );
            }
            self.apply(&b, objects, &sender)?;
        }
        // Direct reports only. Relayed location hints cannot establish
        // custody, and a peer cannot retract someone else's claim.
        for loc in batch.locations.unwrap_or_default() {
            if loc.node != sender
                || !matches!(loc.form.as_str(), "whole" | "gone")
                || self.blobs.path(&loc.blob).is_err()
            {
                continue;
            }
            self.db.execute(
                "INSERT INTO locations VALUES(?1,?2,?3,?4,?5)
                 ON CONFLICT(bucket,hash,node) DO UPDATE SET form=excluded.form,ts=excluded.ts
                 WHERE excluded.ts>locations.ts",
                params![id, loc.blob, sender, loc.form, loc.ts],
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
