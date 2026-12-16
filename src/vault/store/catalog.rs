//! Catalog rows always carry the original owner signatures. Selection
//! is by full name or an unambiguous ID prefix of at least eight bytes.
use super::{Bucket, Policy, Session};
use crate::vault::bucket;
use anyhow::{Context, Result, ensure};
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Default, Deserialize)]
#[serde(default)]
pub(in crate::vault) struct Placement {
    mode: String,
    pub(in crate::vault) root: Option<String>,
    keep: Option<i64>,
}

pub(in crate::vault) struct Summary {
    pub objects: u64,
    pub files: u64,
    pub held: u64,
    pub keep: i64,
    bytes: i64,
    unconfirmed: i64,
    pub(super) conflicts: usize,
    pub(super) held_deletions: i64,
}

impl Session<'_> {
    pub fn create(&self, genesis: &[u8], raw: &[u8]) -> Result<Value> {
        let (id, name) = bucket::verify(genesis, self.ledger)?;
        self.allow(&id, "write")?;
        Policy::verify(raw, self.ledger, &id, false)?;
        let inserted = self.db.execute(
            "INSERT INTO buckets(id,circle,name,genesis,policy,mode)
             VALUES(?1,?2,?3,?4,?5,'full') ON CONFLICT(id) DO NOTHING",
            params![id, self.ledger.root, name, genesis, raw],
        )?;
        ensure!(inserted == 1, "bucket already exists");
        self.info(&self.bucket(&id)?)
    }

    pub fn reviews(&self) -> Result<Vec<bucket::Review>> {
        let mut query = self
            .db
            .prepare("SELECT id,genesis,policy FROM buckets WHERE circle=?1 ORDER BY id")?;
        let mut rows = query.query([&self.ledger.root])?;
        let mut pending = vec![];
        while let Some(row) = rows.next()? {
            let id: String = row.get(0)?;
            if self.allow(&id, "write").is_err() {
                continue;
            }
            if let Some(item) = bucket::Review::inspect(
                self.ledger,
                &id,
                &row.get::<_, Vec<u8>>(1)?,
                &row.get::<_, Vec<u8>>(2)?,
            )? {
                pending.push(item);
            }
        }
        Ok(pending)
    }

    pub fn recover(&self, digest: &str, raw: &[u8], policy: &[u8]) -> Result<Value> {
        let (id, _) = bucket::verify(raw, self.ledger)?;
        self.allow(&id, "write")?;
        let (prior, old): (Vec<u8>, Vec<u8>) = self.db.query_row(
            "SELECT genesis,policy FROM buckets WHERE id=?1 AND circle=?2",
            params![id, self.ledger.root],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let item =
            bucket::Review::inspect(self.ledger, &id, &prior, &old)?.context("already current")?;
        item.check(digest, self.ledger, raw, policy)?;
        self.db.execute(
            "UPDATE buckets SET genesis=?2,policy=?3 WHERE id=?1",
            params![id, raw, policy],
        )?;
        self.info(&self.bucket(&id)?)
    }

    pub fn signed(&self, b: &Bucket) -> Result<(Vec<u8>, Vec<u8>)> {
        Ok(self.db.query_row(
            "SELECT genesis,policy FROM buckets WHERE id=?1",
            [&b.id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?)
    }

    pub fn update_policy(&self, b: &Bucket, raw: &[u8]) -> Result<Policy> {
        self.allow(&b.id, "write")?;
        self.accept_policy(b, raw)
    }

    pub(super) fn accept_policy(&self, b: &Bucket, raw: &[u8]) -> Result<Policy> {
        let policy = Policy::verify(raw, self.ledger, &b.id, false)?;
        ensure!(
            policy.version > b.policy.version,
            "policy revision already superseded"
        );
        self.db.execute(
            "UPDATE buckets SET policy=?2 WHERE id=?1",
            params![b.id, raw],
        )?;
        Ok(policy)
    }

    pub fn place(&self, b: &Bucket, p: Placement) -> Result<String> {
        let mode = match p.mode.as_str() {
            "" | "none" => "none",
            "cache" => "cache",
            "full" => "full",
            _ => anyhow::bail!("expected full, cache or none"),
        };
        if mode != "none" {
            self.allow(&b.id, "blob")?;
        } else {
            ensure!(
                !self.has_writable_mount(&b.id)?,
                "bucket has a writable mount, unmount it first"
            );
        }
        ensure!(p.keep.is_none_or(|k| k >= 0), "negative cache budget");
        if let Some(keep) = p.keep.filter(|k| *k > 0) {
            ensure!(mode == "cache", "budget requires a cache placement");
            self.db.execute(
                "INSERT INTO cache_limits(bucket,keep) VALUES(?1,?2)
                ON CONFLICT(bucket) DO UPDATE SET keep=excluded.keep,unconfirmed=0",
                params![b.id, keep],
            )?;
        } else if mode != "cache" || p.keep == Some(0) {
            self.db
                .execute("DELETE FROM cache_limits WHERE bucket=?1", [&b.id])?;
        }
        self.db
            .execute("DELETE FROM folders WHERE bucket=?1", [&b.id])?;
        self.roots
            .configure(self.db, &b.id, mode, p.root.as_deref())?;
        self.db.execute(
            "UPDATE buckets SET mode=?2 WHERE id=?1",
            params![b.id, mode],
        )?;
        Ok(b.id.clone())
    }

    pub(super) fn verify_cached(&self, id: &str, genesis: &[u8], policy: &[u8]) -> Result<Policy> {
        if self.ledger.signer() != self.ledger.root {
            ensure!(
                bucket::verify(genesis, self.ledger)?.0 == id,
                "wrong genesis"
            );
        }
        Policy::verify(policy, self.ledger, id, true)
    }

    pub(in crate::vault) fn catalog(&self, reference: Option<&str>) -> Result<Vec<Bucket>> {
        let mut query = self.db.prepare(
            "SELECT id,name,policy,mode,genesis FROM buckets WHERE circle=?1 AND
             (?2 IS NULL OR name=?2 OR (length(?2)>=8 AND substr(id,1,length(?2))=?2))
             ORDER BY name,id",
        )?;
        let mut rows = query.query(params![self.ledger.root, reference])?;
        let mut buckets = vec![];
        while let Some(row) = rows.next()? {
            let id: String = row.get(0)?;
            if self.allow(&id, "sync").is_err() {
                continue;
            }
            let raw: Vec<u8> = row.get(2)?;
            // Keep disqualified records and their contents on disk. A
            // missing bucket also blocks reclaim through all_buckets().
            let genesis: Vec<u8> = row.get(4)?;
            let policy = match self.verify_cached(&id, &genesis, &raw) {
                Ok(policy) => policy,
                Err(e) if e.is::<crate::authority::history::Retired>() => continue,
                Err(e) => return Err(e),
            };
            buckets.push(Bucket {
                id,
                name: row.get(1)?,
                policy,
                mode: row.get(3)?,
            });
        }
        Ok(buckets)
    }

    pub fn bucket(&self, reference: &str) -> Result<Bucket> {
        let mut matches = self.catalog(Some(reference))?;
        ensure!(matches.len() <= 1, "ambiguous bucket, use the ID");
        matches.pop().context("unknown bucket")
    }

    pub fn summary(&self, b: &Bucket) -> Result<Summary> {
        self.visible_summary(b, None)
    }

    pub fn visible_summary(&self, b: &Bucket, peer: Option<libp2p::PeerId>) -> Result<Summary> {
        let mut objects = 0;

        let held_deletions: i64 =
            self.db
                .query_row("SELECT count(*) FROM held WHERE bucket=?1", [&b.id], |r| {
                    r.get(0)
                })?;
        let mut files = 0;
        let mut held = 0;
        let live = self.live_objects(b)?;
        let conflicts = crate::vault::object::tree::render(&live)?
            .values()
            .filter(|e| e.conflict)
            .count();
        for obj in live {
            objects += 1;
            let head = obj.head()?;
            if !head.blob.is_empty() {
                files += 1;
                if let Some(peer) = peer
                    && !self.may_disclose(peer, &head.blob)?
                {
                    continue;
                }
                if self.roots.has(&head.blob) {
                    held += 1;
                }
            }
        }
        let (keep, bytes, unconfirmed): (i64, i64, i64) = self
            .db
            .query_row(
                "SELECT keep,bytes,unconfirmed FROM cache_limits WHERE bucket=?1",
                [&b.id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?
            .unwrap_or_default();
        Ok(Summary {
            objects,
            files,
            held,
            keep,
            bytes,
            unconfirmed,
            conflicts,
            held_deletions,
        })
    }

    pub fn info(&self, b: &Bucket) -> Result<Value> {
        let stats = self.summary(b)?;
        let folder = self.folder_path(&b.id)?;
        let available = self.roots.writer(&b.id).is_ok()
            && folder
                .as_deref()
                .is_none_or(|dir| self.folder_available(b, dir));
        let storage = folder
            .as_ref()
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| self.roots.storage(&b.id));
        Ok(json!({
            "id":b.id, "owner":self.ledger.root, "name":b.name, "sub":b.mode,
            "participation":self.policy.access(&b.id),
            "mounts":self.mount_dirs(&b.id)?,"folder":folder.as_deref().unwrap_or_default(), "storage":storage,
            "root":self.roots.configured(&b.id).and_then(|p|p.to_str()).unwrap_or_default(),
            "storage_available":available, "keep":stats.keep, "cache_bytes":stats.bytes,
            "cache_unconfirmed":stats.unconfirmed, "conflicts":stats.conflicts,
            "held_deletions":stats.held_deletions, "objects":stats.objects,
            "files":stats.files, "held":stats.held, "peers":self.peer_view(Some(b))?
        }))
    }

    pub fn list_buckets(&self) -> Result<Vec<Value>> {
        self.catalog(None)?.iter().map(|b| self.info(b)).collect()
    }

    pub fn status(&self, scrubbing: bool) -> Result<Value> {
        let count = self.catalog(None)?.len();
        Ok(
            json!({"storage":self.blobs.root,"buckets":count,"folders":self.folders()?,"mounts":self.mount_infos()?,"scrub":self.scrub_info(scrubbing)?,
            "version":env!("CARGO_PKG_VERSION"),"peer_id":self.me.peer.to_string(),
            "mesh_name":self.me.name,"mesh":self.online,"peers":self.peer_view(None)?,"circles":[{"did":self.ledger.root,"name":self.ledger.name,"attested":true,"buckets":count}]}),
        )
    }
}
