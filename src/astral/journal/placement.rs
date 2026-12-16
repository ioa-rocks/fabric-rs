//! Trusted routes come from the authenticated speaker, never an
//! arbitrary peer identifier in its announcement.
use super::Journal;
use crate::{
    astral::{
        error::Failure,
        model::Request,
        peer::{
            Host,
            wire::{Registry, Subject},
        },
    },
    auth::Member,
    mesh::ledger::Ledger,
};
use anyhow::{Result, ensure};
use libp2p::PeerId;
use rusqlite::params;
use std::collections::HashSet;

fn can_host(ledger: &Ledger, member: Option<&Member>, name: &str, now: u64) -> bool {
    member.is_some_and(|m| {
        ledger
            .authorize(&m.chain, &m.did, "subject", name, "host", now)
            .is_ok()
    })
}

impl Journal {
    pub(in crate::astral) fn registry(&self, ledger: &Ledger, now: u64) -> Result<Registry> {
        let mut query = self.db.prepare(
            "SELECT name,spread,draining FROM active_subjects WHERE circle=?1 ORDER BY name",
        )?;
        let mut rows = query.query([&ledger.root])?;
        let members = ledger.live(now);
        let me = members.get(&self.device.public().to_peer_id()).copied();
        let mut registry = Registry::default();
        while let Some(row) = rows.next()? {
            let name: String = row.get(0)?;
            if !can_host(ledger, me, &name, now) {
                continue;
            }
            let entry = Subject {
                circle: ledger.root.clone(),
                name,
            };
            if row.get::<_, bool>(1)? {
                registry.spread.push(entry.clone());
            }
            if row.get::<_, bool>(2)? {
                registry.draining.push(entry.clone());
            }
            registry.refs.push(entry);
        }
        Ok(registry)
    }

    pub(in crate::astral) fn learn(
        &mut self,
        ledger: &Ledger,
        peer: PeerId,
        places: Registry,
        now: u64,
    ) -> Result<()> {
        let spread: HashSet<_> = places.spread.into_iter().collect();
        let draining: HashSet<_> = places.draining.into_iter().collect();
        let tx = self.db.transaction()?;
        let members = ledger.live(now);
        let speaker = members.get(&peer).copied();
        let host = peer.to_string();
        tx.execute(
            "DELETE FROM placements WHERE circle=?1 AND host=?2",
            [&ledger.root, &host],
        )?;
        for entry in places.refs {
            let r = Request {
                name: entry.name.clone(),
                ..Default::default()
            };
            r.validate("subjects")?;
            if entry.circle != ledger.root || !can_host(ledger, speaker, &entry.name, now) {
                continue;
            }
            tx.execute(
                "INSERT OR REPLACE INTO placements SELECT ?1,?2,?3,?4,?5
                    WHERE NOT EXISTS (SELECT 1 FROM board_predecessors JOIN subjects ON subject=id
                      WHERE circle=?1 AND name=?2 AND host=?3)",
                params![
                    ledger.root,
                    entry.name,
                    host,
                    spread.contains(&entry),
                    draining.contains(&entry)
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub(in crate::astral) fn hosts(
        &self,
        ledger: &Ledger,
        name: &str,
        now: u64,
    ) -> Result<Vec<Host>> {
        let mut query = self.db.prepare(
            "SELECT host,spread,draining,selected FROM effective_placements WHERE circle=?1 AND name=?2
             UNION ALL SELECT ?3,spread,draining,0 FROM active_subjects WHERE circle=?1 AND name=?2",
        )?;
        let local = self.device.public().to_peer_id();
        let mut rows = query.query(params![ledger.root, name, local.to_string()])?;
        let members = ledger.live(now);
        let mut hosts = vec![];
        while let Some(row) = rows.next()? {
            let peer: PeerId = row.get::<_, String>(0)?.parse()?;
            if can_host(ledger, members.get(&peer).copied(), name, now) {
                hosts.push(Host {
                    peer,
                    spread: row.get(1)?,
                    draining: row.get(2)?,
                });
            } else if row.get::<_, bool>(3)? {
                anyhow::bail!(Failure::Denied("selected host has lost authority"));
            }
        }
        ensure!(
            hosts.len() < 2 || hosts.iter().all(|h| h.spread),
            Failure::Conflict("multiple hosts without shared spread placement")
        );
        Ok(hosts)
    }

    pub(in crate::astral) fn remember(
        &mut self,
        r: &Request,
        did: &str,
        host: PeerId,
        kind: &str,
        ids: &[String],
        now: i64,
    ) -> Result<()> {
        let tx = self.db.transaction()?;
        for id in ids {
            tx.execute(
                "INSERT OR REPLACE INTO origins VALUES(?1,?2,?3,?4,?5,?6,?7)",
                params![r.circle, r.name, id, did, kind, host.to_string(), now],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub(in crate::astral) fn origin(
        &self,
        r: &Request,
        did: &str,
        kind: &str,
    ) -> Result<Option<PeerId>> {
        use rusqlite::OptionalExtension;
        let host = self
            .db
            .query_row(
                "SELECT host FROM origins WHERE circle=?1 AND name=?2
             AND id=?3 AND principal=?4 AND kind=?5",
                params![r.circle, r.name, r.event_id, did, kind],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        Ok(host.map(|id| id.parse()).transpose()?)
    }
}
