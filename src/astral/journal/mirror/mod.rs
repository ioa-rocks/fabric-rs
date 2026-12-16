//! One local pin per persistent board. The source owns all mutations.
//! The receiver holds a separate, non-routable projection.
pub(super) mod changes;
mod control;
mod handoff;
pub(in crate::astral) use handoff::authority_digest;
pub(super) use handoff::fence;
mod transfer;

use super::{Journal, Operation, SECOND};
use crate::mesh::ledger::Ledger;
use anyhow::{Context, Result, ensure};
use fabric_replica::{Feed, MAX_PAGE, Scope};
use libp2p::PeerId;
use rusqlite::{Connection, OptionalExtension, Row};

struct Session {
    name: String,
    circle: String,
    id: String,
    source: String,
    mirror: String,
    writing: bool,
    budget: i64,
}

impl Session {
    const SELECT: &'static str =
        "SELECT name,circle,session,source,mirror,writing,budget FROM mirror_sessions";

    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            name: row.get(0)?,
            circle: row.get(1)?,
            id: row.get(2)?,
            source: row.get(3)?,
            mirror: row.get(4)?,
            writing: row.get(5)?,
            budget: row.get(6)?,
        })
    }

    fn find(db: &Connection, name: &str) -> Result<Option<Self>> {
        let sql = format!("{} WHERE name=?1", Self::SELECT);
        Ok(db.query_row(&sql, [name], Self::from_row).optional()?)
    }

    fn endpoints(&self) -> (&str, &str) {
        if self.writing {
            (&self.source, &self.mirror)
        } else {
            (&self.mirror, &self.source)
        }
    }

    fn authorize(&self, ledger: &Ledger, local: PeerId, peer: PeerId, at: u64) -> Result<()> {
        let (here, there) = self.endpoints();
        ensure!(
            self.circle == ledger.root && here == local.to_string() && there == peer.to_string(),
            "unexpected mirror endpoint"
        );
        let members = ledger.live(at);
        for id in [local, peer] {
            let member = members.get(&id).context("inactive mirror endpoint")?;
            for verb in ["host", "read"] {
                ledger.authorize(&member.chain, &member.did, "subject", &self.name, verb, at)?;
            }
        }
        Ok(())
    }

    fn feed(&self, db: &Connection, create: bool) -> Result<Feed> {
        let resource = format!("{}/{}", self.circle, self.name);
        let scope = Scope {
            resource: &resource,
            incarnation: &self.id,
            source: &self.source,
        };
        // Incoming log rows only exist inside the projection transaction.
        let limit = if self.writing {
            self.budget
        } else {
            MAX_PAGE as i64
        };
        let open = if create { Feed::open } else { Feed::resume };
        open(db, scope, self.endpoints().0, &self.mirror, limit)
    }
}
