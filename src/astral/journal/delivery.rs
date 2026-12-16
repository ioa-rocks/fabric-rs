use super::{Operation, SECOND};
use crate::astral::error::Failure;
use crate::astral::{model::Event, signing::check_claim};
use anyhow::{Result, ensure};
use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};

impl Operation<'_> {
    pub(super) fn append(&self, board: bool) -> Result<Value> {
        self.allow_append(board)?;
        let mut ev = self.req.event.clone();
        ev.prepare(&self.actor.label, self.now)?;
        ev.signer.clear();
        ev.signature.clear();
        let (accepts, draining, capacity, last): (String, bool, i64, i64) = self.tx.query_row(
            "SELECT accepts,draining,capacity,last_seq FROM subjects WHERE id=?1",
            [self.sub],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;
        let kinds: Vec<String> = serde_json::from_str(&accepts)?;
        ensure!(
            kinds.is_empty() || kinds.contains(&ev.kind),
            "subject rejects event kind"
        );
        let id = ev.id.clone();
        let body = if board {
            self.post_body(
                ev,
                last.checked_add(1).ok_or(Failure::Conflict("board full"))?,
            )?
        } else {
            let seen: bool = self.tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM events WHERE subject=?1 AND id=?2)",
                params![self.sub, id],
                |row| row.get(0),
            )?;
            if seen {
                None
            } else {
                Some(serde_json::to_string(&ev)?)
            }
        };
        let Some(body) = body else {
            return Ok(json!({"id":id,"fresh":false}));
        };
        ensure!(!draining, Failure::Conflict("subject is draining"));
        ensure!(capacity == 0 || last < capacity, "subject full");
        self.tx.execute(
            "UPDATE subjects SET last_seq=last_seq+1 WHERE id=?1",
            [self.sub],
        )?;
        self.tx.execute(
            "INSERT INTO events(subject,seq,id,body) VALUES(?1,?2,?3,?4)",
            params![self.sub, last + 1, id, body],
        )?;
        if board {
            self.mirror_post(&body)?;
        }
        if self.req.reply {
            self.open_call(&id)?;
        }
        Ok(json!({"id":id,"fresh":true}))
    }

    // Drop claims whose signing proof no longer works. One failed
    // worker cannot keep the rest of an exclusive subject locked.
    pub(super) fn prune(&self) -> Result<()> {
        self.tx.execute(
            "DELETE FROM leases WHERE subject=?1 AND deadline<=?2",
            params![self.sub, self.now],
        )?;
        // A batch of claims generally shares a single proof. Verify
        // each distinct proof once, regardless of the number of events.
        let mut query = self
            .tx
            .prepare("SELECT DISTINCT principal,proof FROM leases WHERE subject=?1")?;
        let holds = query
            .query_map([self.sub], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for (did, raw) in holds {
            if check_claim(self.ledger, &raw, &did, &self.req.name, self.at()).is_err() {
                self.tx.execute(
                    "DELETE FROM leases WHERE subject=?1 AND principal=?2 AND proof=?3",
                    params![self.sub, did, raw],
                )?;
            }
        }
        Ok(())
    }

    pub(super) fn claim(&self) -> Result<Value> {
        self.allow("claim")?;
        self.prune()?;
        let r = self.req;
        let lease = if r.lease_s == 0 {
            30
        } else {
            r.lease_s.min(600)
        };
        let until = self.now + i64::from(lease) * SECOND;
        let conflict: bool = self.tx.query_row(
            "SELECT delivery='exclusive' AND EXISTS(
            SELECT 1 FROM leases WHERE subject=?1 AND (principal<>?2 OR consumer<>?3))
            FROM subjects WHERE id=?1",
            params![self.sub, self.actor.did, r.consumer],
            |row| row.get(0),
        )?;
        ensure!(
            !conflict,
            Failure::Conflict("exclusive subject held by another consumer")
        );
        let mut query = self.tx.prepare(
            "SELECT e.id,e.body,c.caller IS NOT NULL AND c.closed=0
            FROM events e LEFT JOIN leases l USING(subject,id) LEFT JOIN calls c USING(subject,id)
            WHERE e.subject=?1 AND e.acked_by IS NULL AND
            (l.id IS NULL OR (l.principal=?2 AND l.consumer=?3)) ORDER BY e.seq LIMIT ?4",
        )?;
        let mut rows = query.query(params![
            self.sub,
            self.actor.did,
            r.consumer,
            r.n.clamp(1, 256)
        ])?;
        let mut out = vec![];
        let mut total = 0;
        while let Some(row) = rows.next()? {
            let raw: String = row.get(1)?;
            total += raw.len();
            let limit = if self.remote {
                192 * 1024
            } else {
                2 * 1024 * 1024
            };
            if total > limit && out.is_empty() {
                anyhow::bail!("event too large for remote delivery")
            }
            if total > limit {
                break;
            }
            let ev: Event = serde_json::from_str(&raw)?;
            out.push((ev, row.get::<_, bool>(2)?));
        }
        let mut claims = vec![];
        for (event, awaited) in out {
            self.tx.execute(
                "INSERT OR REPLACE INTO leases(subject,id,principal,proof,consumer,deadline)
                 VALUES(?1,?2,?3,?4,?5,?6)",
                params![
                    self.sub,
                    event.id,
                    self.actor.did,
                    self.actor.raw,
                    r.consumer,
                    until
                ],
            )?;
            claims.push(json!({
                "event": event,
                "consumer": r.consumer,
                "lease_until": until,
                "awaited": awaited
            }));
        }
        Ok(Value::Array(claims))
    }

    // Reading and advancing are separate. A client commits its cursor
    // only after it has durably incorporated the returned events.
    pub(super) fn read(&self, op: &str) -> Result<Value> {
        self.allow("read")?;
        let r = self.req;
        ensure!(r.after >= 0, "invalid cursor");
        if op == "cursor" {
            ensure!(!r.cursor.is_empty(), "cursor name required");
            let last: i64 = self.tx.query_row(
                "SELECT last_seq FROM subjects WHERE id=?1",
                [self.sub],
                |row| row.get(0),
            )?;
            ensure!(r.after <= last, "cursor beyond journal");
            self.tx.execute(
                "INSERT INTO cursors VALUES(?1,?2,?3,?4) ON CONFLICT(subject,principal,label)
                DO UPDATE SET seq=max(seq,excluded.seq)",
                params![self.sub, self.actor.did, r.cursor, r.after],
            )?;
        }
        let mut after = self
            .tx
            .query_row(
                "SELECT seq FROM cursors WHERE subject=?1 AND principal=?2 AND label=?3",
                params![self.sub, self.actor.did, r.cursor],
                |row| row.get::<_, i64>(0),
            )
            .optional()?
            .unwrap_or(0)
            .max(r.after);
        let mut events = vec![];
        if op == "read" {
            let mut query = self.tx.prepare(
                "SELECT seq,body FROM events WHERE subject=?1 AND seq>?2 ORDER BY seq LIMIT ?3",
            )?;
            let mut rows = query.query(params![self.sub, after, r.n.clamp(1, 256)])?;
            let mut total = 0;
            while let Some(row) = rows.next()? {
                let raw: String = row.get(1)?;
                total += raw.len();
                if !events.is_empty() && total > 2 * 1024 * 1024 {
                    break;
                }
                after = row.get(0)?;
                events.push(serde_json::from_str::<Event>(&raw)?);
            }
        }
        Ok(json!({"events":events,"after":after}))
    }
}
