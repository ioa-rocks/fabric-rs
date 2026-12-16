//! Reverse references make range authorization independent of bucket size.
//! Each edit replaces the index rows in the same transaction as the heads.
use super::{Bucket, Session};
use crate::{auth, vault::object::Object};
use anyhow::{Context, Result, ensure};
use libp2p::PeerId;
use rusqlite::{Connection, params};
use std::fs::File;

pub(super) fn index(db: &Connection, bucket: &str, object: &Object) -> Result<()> {
    db.execute(
        "DELETE FROM head_refs WHERE bucket=?1 AND object=?2",
        params![bucket, object.id],
    )?;
    for rev in &object.heads {
        if !rev.blob.is_empty() {
            db.execute(
                "INSERT OR IGNORE INTO head_refs VALUES(?1,?2,?3)",
                params![bucket, object.id, rev.blob],
            )?;
        }
    }
    Ok(())
}

pub(super) fn upgrade(db: &mut Connection) -> Result<()> {
    let version = db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))?;
    ensure!((0..=1).contains(&version), "unknown Vault schema version");
    if version == 1 {
        return Ok(());
    }
    let tx = db.transaction()?;
    {
        let mut query = tx.prepare("SELECT bucket,body FROM objects")?;
        let mut rows = query.query([])?;
        while let Some(row) = rows.next()? {
            let obj: Object = auth::decode(&row.get::<_, Vec<u8>>(1)?)?;
            index(&tx, &row.get::<_, String>(0)?, &obj)?;
        }
    }
    tx.pragma_update(None, "user_version", 1)?;
    tx.commit()?;
    Ok(())
}

impl Session<'_> {
    pub fn peer_may(&self, peer: PeerId, id: &str, verb: &str) -> Result<()> {
        ensure!(
            self.policy.accepts(id, peer),
            "peer outside local bucket policy"
        );
        let now = auth::now()?;
        let members = self.ledger.live(now);
        let remote = members.get(&peer).context("inactive peer")?;
        self.ledger
            .authorize(&remote.chain, &remote.did, "bucket", id, verb, now)
    }

    fn shared(&self, peer: PeerId, id: &str) -> Result<Bucket> {
        ensure!(self.policy.shares(id, peer), "local sharing disabled");
        self.peer_may(peer, id, "blob")?;
        self.allow(id, "blob")?;
        let b = self.bucket(id)?;
        ensure!(b.id == id, "peer must name an exact bucket ID");
        Ok(b)
    }

    pub fn open_shared(
        &self,
        peer: PeerId,
        id: &str,
        hash: &str,
    ) -> Result<(File, crate::vault::blob::Blobs)> {
        self.shared(peer, id)?;
        ensure!(self.may_disclose(peer, hash)?, "blob unavailable");
        let blobs = self.roots.locate(id, hash).context("blob unavailable")?;
        let path = blobs.path(hash)?;
        let mut query = self.db.prepare(
            "SELECT body FROM objects o JOIN head_refs r ON o.bucket=r.bucket AND o.id=r.object
             WHERE r.bucket=?1 AND r.hash=?2",
        )?;
        let mut rows = query.query([id, hash])?;
        while let Some(row) = rows.next()? {
            let obj: Object = auth::decode(&row.get::<_, Vec<u8>>(0)?)?;
            if obj.heads.iter().any(|r| r.blob == hash) {
                let file = File::open(path)?;
                ensure!(file.metadata()?.is_file(), "not a blob");
                return Ok((file, blobs.clone()));
            }
        }
        anyhow::bail!("bucket does not reference this blob")
    }

    pub fn holdings(&self, peer: PeerId, id: &str, hashes: &[String]) -> Result<(bool, Vec<bool>)> {
        let b = self.shared(peer, id)?;
        let retained = self.retained(&b, false)?;
        let held = hashes
            .iter()
            .map(|h| Ok(retained.contains(h) && self.may_disclose(peer, h)? && self.roots.has(h)))
            .collect::<Result<Vec<_>>>()?;
        Ok((b.mode == "full", held))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::{encode, object::Revision};

    #[test]
    fn upgrade_indexes_existing_heads_and_replacement_removes_stale_refs() -> Result<()> {
        let mut db = Connection::open_in_memory()?;
        db.execute_batch(include_str!("schema.sql"))?;
        db.execute(
            "INSERT INTO buckets VALUES('b','circle','docs',x'',x'','full')",
            [],
        )?;
        let mut obj = Object::new(
            "file".into(),
            Revision {
                blob: "first".into(),
                ..Default::default()
            },
            "device",
            1,
        )?;
        db.execute(
            "INSERT INTO objects VALUES('b',?1,'file',0,?2)",
            params![obj.id, encode(&obj)?],
        )?;
        upgrade(&mut db)?;
        let hashes = || {
            db.query_row("SELECT group_concat(hash) FROM head_refs", [], |r| {
                r.get::<_, String>(0)
            })
        };
        assert_eq!(hashes()?, "first");
        obj.heads[0].blob = "second".into();
        index(&db, "b", &obj)?;
        assert_eq!(hashes()?, "second");
        Ok(())
    }
}
