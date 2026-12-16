//! The blob store deduplicates across buckets in one circle. A writer can
//! name an existing hash in a different bucket without possessing the bytes.
//! Keep the association after edits so replacing a head cannot lift a veto.
use super::Session;
use crate::participation::Access;
use anyhow::Result;
use libp2p::PeerId;
use rusqlite::Connection;

pub(super) fn install(db: &mut Connection) -> Result<()> {
    if db.table_exists(None, "blob_scopes")? {
        return Ok(());
    }
    // Additive migration. Older builds can still edit heads and the trigger
    // keeps the associations current across a binary rollback.
    let tx = db.transaction()?;
    tx.execute_batch(
        "CREATE TABLE blob_scopes (
            hash TEXT NOT NULL, bucket TEXT NOT NULL,
            PRIMARY KEY(hash,bucket)
        ) WITHOUT ROWID;
        INSERT OR IGNORE INTO blob_scopes SELECT hash,bucket FROM head_refs;
        INSERT OR IGNORE INTO blob_scopes SELECT hash,bucket FROM versions;
        CREATE TRIGGER track_blob_scope AFTER INSERT ON head_refs BEGIN
            INSERT OR IGNORE INTO blob_scopes VALUES(NEW.hash,NEW.bucket);
        END;",
    )?;
    tx.commit()?;
    Ok(())
}

impl Session<'_> {
    // Check after authorizing the requested bucket. A current head in that
    // bucket is still required to serve any bytes.
    pub(super) fn may_disclose(&self, peer: PeerId, hash: &str) -> Result<bool> {
        if self.policy.vault_default == Access::Share && self.policy.buckets.is_empty() {
            return Ok(true);
        }
        let mut query = self
            .db
            .prepare_cached("SELECT bucket FROM blob_scopes WHERE hash=?1")?;
        let mut rows = query.query([hash])?;
        while let Some(row) = rows.next()? {
            if !self.policy.shares(&row.get::<_, String>(0)?, peer) {
                return Ok(false);
            }
        }
        Ok(true)
    }
}
