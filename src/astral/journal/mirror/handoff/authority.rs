//! Authorize the cut against the same revocations and key history on
//! both nodes. After the fence, additional restrictions may have arrived.
//! Retain hashes only, with no copy of circle admissions in the board.
use super::{Ledger, Session};
use anyhow::{Result, ensure};
use rusqlite::{Connection, params};
use std::collections::BTreeSet;

pub(super) struct Authority(BTreeSet<[u8; 32]>);

impl Authority {
    pub(super) fn current(ledger: &Ledger) -> Self {
        let set = ledger.export();
        Self(
            set.r
                .iter()
                .chain(&set.h)
                .map(|record| *blake3::hash(record).as_bytes())
                .collect(),
        )
    }

    pub(super) fn digest(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new_derive_key("ioa.astral.handoff.authority.v1");
        for id in &self.0 {
            h.update(id);
        }
        *h.finalize().as_bytes()
    }

    pub(super) fn remember(&self, db: &Connection, s: &Session) -> Result<()> {
        db.execute(
            "INSERT OR IGNORE INTO mirror_prepared(session,authority,records) VALUES(?1,?2,?3)",
            params![
                s.id,
                self.digest(),
                self.0.iter().flatten().copied().collect::<Vec<u8>>()
            ],
        )?;
        Ok(())
    }

    pub(super) fn check(&self, db: &Connection, s: &Session, digest: [u8; 32]) -> Result<()> {
        let records: Vec<u8> = db.query_row(
            "SELECT records FROM mirror_prepared WHERE session=?1 AND authority=?2",
            params![s.id, digest],
            |r| r.get(0),
        )?;
        let ids = records.chunks_exact(32);
        ensure!(ids.remainder().is_empty(), "invalid authority snapshot");
        let mut required = BTreeSet::new();
        for id in ids {
            required.insert(id.try_into()?);
        }
        ensure!(
            required.is_subset(&self.0) && Self(required).digest() == digest,
            "missing circle revocations or key history"
        );
        Ok(())
    }
}
