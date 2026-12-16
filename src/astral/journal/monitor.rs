//! Entity leases live with the inbox. Enqueue each generation's
//! notices in the same transaction that marks it notified, including
//! when a new heartbeat arrives before the background sweep.
use super::{Journal, Operation, SECOND};
use crate::{astral::model::Event, authority::Chain, mesh::ledger::Ledger};
use anyhow::Result;
use rusqlite::{Transaction, params};
use serde_json::{Value, json};

fn expire(tx: &Transaction<'_>, ledger: &Ledger, now: i64, only: Option<&str>) -> Result<bool> {
    let mut query = tx.prepare(
        "SELECT h.entity,h.generation,w.watcher,w.principal,w.proof
         FROM heartbeats h JOIN watches w USING(circle,entity)
         WHERE h.circle=?1 AND h.deadline<=?2 AND NOT h.notified
         AND (?3 IS NULL OR h.entity=?3)",
    )?;
    let mut rows = query.query(params![ledger.root, now, only])?;
    let mut changed = false;
    let mut withdrawn = vec![];
    while let Some(row) = rows.next()? {
        let entity: String = row.get(0)?;
        let generation: i64 = row.get(1)?;
        let watcher: String = row.get(2)?;
        let did: String = row.get(3)?;
        let proof: Vec<u8> = row.get(4)?;
        let inbox = format!("subject:{entity}");
        let checked = Chain::verify(&proof, &ledger.root).and_then(|chain| {
            ledger.authorize(
                &chain,
                &did,
                "subject",
                &inbox,
                "read",
                (now / SECOND) as u64,
            )
        });
        if checked.is_err() {
            withdrawn.push((entity, watcher));
            continue;
        }
        let event = Event {
            id: format!("death-{entity}-{generation}"),
            kind: "system".into(),
            source: "astral".into(),
            content: format!("death:{entity}"),
            correlation_id: entity,
            at: now,
            ..Default::default()
        };
        tx.execute(
            "INSERT OR IGNORE INTO outbox(circle,name,id,event) VALUES(?1,?2,?3,?4)",
            params![
                ledger.root,
                watcher,
                event.id,
                serde_json::to_string(&event)?
            ],
        )?;
        changed = true;
    }
    for (entity, watcher) in withdrawn {
        tx.execute(
            "DELETE FROM watches WHERE circle=?1 AND entity=?2 AND watcher=?3",
            params![ledger.root, entity, watcher],
        )?;
    }
    tx.execute(
        "UPDATE heartbeats SET notified=1 WHERE circle=?1 AND deadline<=?2
        AND NOT notified AND (?3 IS NULL OR entity=?3)",
        params![ledger.root, now, only],
    )?;
    Ok(changed)
}

impl Journal {
    pub(in crate::astral) fn lapse(&mut self, ledger: &Ledger, now: i64) -> Result<bool> {
        let tx = self.db.transaction()?;
        let changed = expire(&tx, ledger, now, None)?;
        tx.commit()?;
        Ok(changed)
    }
}

impl Operation<'_> {
    pub(super) fn monitor(&self, op: &str) -> Result<Value> {
        let r = self.req;
        self.allow(if op == "heartbeat" { "claim" } else { "read" })?;
        // A new subscription cannot observe a prior generation's lapse.
        expire(&self.tx, self.ledger, self.now, Some(&r.name))?;
        if op == "heartbeat" {
            let ttl = if r.lease_s == 0 {
                30
            } else {
                r.lease_s.min(600)
            };
            self.tx.execute(
                "INSERT INTO heartbeats VALUES(?1,?2,1,?3,0)
                ON CONFLICT(circle,entity) DO UPDATE SET generation=generation+notified,
                deadline=excluded.deadline,notified=0",
                params![r.circle, r.name, self.now + i64::from(ttl) * SECOND],
            )?;
        } else {
            self.tx.execute(
                "INSERT OR REPLACE INTO watches VALUES(?1,?2,?3,?4,?5)",
                params![r.circle, r.name, r.consumer, self.actor.did, self.actor.raw],
            )?;
        }
        Ok(json!({"ok":true}))
    }

    pub(super) fn monitors(&self) -> Result<Vec<Value>> {
        let mut query = self.tx.prepare(
            "SELECT entity,generation,deadline,notified FROM heartbeats
             WHERE circle=?1 ORDER BY entity",
        )?;
        let mut rows = query.query([&self.req.circle])?;
        let mut monitors = vec![];
        while let Some(row) = rows.next()? {
            monitors.push(json!({
                "circle": self.req.circle,
                "entity": row.get::<_,String>(0)?,
                "gen": row.get::<_,i64>(1)?,
                "until": row.get::<_,i64>(2)?,
                "notified": row.get::<_,bool>(3)?
            }));
        }
        Ok(monitors)
    }
}
