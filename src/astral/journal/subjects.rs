use super::{Operation, SECOND};
use crate::astral::error::Failure;
use anyhow::{Context, Result, ensure};
use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};

impl Operation<'_> {
    pub(super) fn declare(&self) -> Result<Value> {
        let r = self.req;
        let selected: bool = self.tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM selections WHERE circle=?1 AND name=?2)",
            [&r.circle, &r.name],
            |row| row.get(0),
        )?;
        ensure!(
            !selected,
            Failure::Conflict("clear the selected host before declaring locally")
        );
        let delivery = if r.delivery.is_empty() {
            "exclusive"
        } else {
            &r.delivery
        };
        ensure!(
            matches!(delivery, "exclusive" | "shared" | "board"),
            "invalid delivery"
        );
        let previous: Option<(bool, bool)> = self
            .tx
            .query_row(
                "SELECT spread,delivery='board' FROM subjects WHERE circle=?1 AND name=?2",
                [&r.circle, &r.name],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let board = delivery == "board";
        ensure!(
            previous.is_none_or(|(_, was_board)| board == was_board),
            Failure::Conflict("cannot convert between a board and a work queue")
        );
        let spread = r
            .spread
            .or(previous.map(|(spread, _)| spread))
            .unwrap_or(false);
        ensure!(
            !spread || delivery == "shared",
            "spread requires shared delivery"
        );
        let accepts = serde_json::to_string(r.accepts.as_deref().unwrap_or_default())?;
        self.tx.execute("INSERT INTO subjects(circle,name,delivery,accepts,created,touched,idle,capacity,spread)
             VALUES(?1,?2,?3,?4,?5,?5,?6,?7,?8) ON CONFLICT(circle,name) DO UPDATE SET
             delivery=excluded.delivery, accepts=excluded.accepts, touched=excluded.touched,
             idle=excluded.idle, capacity=excluded.capacity, spread=excluded.spread",
             params![r.circle,r.name,delivery,accepts,self.now,i64::from(r.idle_s)*SECOND,r.max_events,spread])?;
        if board && previous.is_none() {
            self.tx.execute(
                "INSERT INTO boards(subject) VALUES(?1)",
                [self.tx.last_insert_rowid()],
            )?;
        }
        self.tx.execute(
            "DELETE FROM expired WHERE circle=?1 AND name=?2",
            [&r.circle, &r.name],
        )?;
        Ok(json!({"ok":true}))
    }

    fn claims(&self) -> Result<Vec<Value>> {
        let mut query = self.tx.prepare(
            "SELECT s.name,l.id,l.consumer,l.deadline,l.principal,l.proof
             FROM leases l JOIN subjects s ON l.subject=s.id
             WHERE s.circle=?1 AND l.deadline>?2 ORDER BY s.name,l.id",
        )?;
        let mut rows = query.query(params![self.req.circle, self.now])?;
        let mut claims = vec![];
        while let Some(row) = rows.next()? {
            let name: String = row.get(0)?;
            let did: String = row.get(4)?;
            let proof: Vec<u8> = row.get(5)?;
            if crate::astral::signing::check_claim(self.ledger, &proof, &did, &name, self.at())
                .is_err()
            {
                continue;
            }
            claims.push(json!({
                "circle": self.req.circle,
                "name": name,
                "event_id": row.get::<_,String>(1)?,
                "consumer": row.get::<_,String>(2)?,
                "until": row.get::<_,i64>(3)?,
                "hold": {"principal": did}
            }));
        }
        Ok(claims)
    }

    fn placements(&self) -> Result<Vec<Value>> {
        let mut query = self.tx.prepare(
            "SELECT name,host,spread,draining,selected FROM effective_placements WHERE circle=?1 ORDER BY name,host",
        )?;
        let mut rows = query.query([&self.req.circle])?;
        let mut result = vec![];
        let members = self.ledger.live(self.at());
        while let Some(row) = rows.next()? {
            let name: String = row.get(0)?;
            let peer: String = row.get(1)?;
            let Some(member) = members.get(&peer.parse::<libp2p::PeerId>()?) else {
                continue;
            };
            if self
                .ledger
                .authorize(
                    &member.chain,
                    &member.did,
                    "subject",
                    &name,
                    "host",
                    self.at(),
                )
                .is_ok()
            {
                result.push(json!({
                    "circle": self.req.circle,
                    "name": name,
                    "host": peer,
                    "spread": row.get::<_,bool>(2)?,
                    "draining": row.get::<_,bool>(3)?,
                    "selected": row.get::<_,bool>(4)?
                }));
            }
        }
        Ok(result)
    }

    pub(super) fn status(&self) -> Result<Value> {
        let mut query = self.tx.prepare(
            "SELECT name,delivery,accepts,created,idle,capacity,spread,draining,
            CASE WHEN delivery='board' THEN 0 ELSE
              (SELECT COUNT(*) FROM events WHERE subject=s.id AND acked_by IS NULL) END,
            (SELECT COUNT(*) FROM calls WHERE subject=s.id),s.last_seq
            FROM active_subjects s WHERE circle=?1 ORDER BY name",
        )?;
        let mut rows = query.query([&self.req.circle])?;
        let mut hosted = vec![];
        while let Some(r) = rows.next()? {
            let accepts: Vec<String> = serde_json::from_str(&r.get::<_, String>(2)?)?;
            hosted.push(json!({
                "name": r.get::<_,String>(0)?,
                "circle": self.req.circle,
                "delivery": r.get::<_,String>(1)?,
                "last_seq": r.get::<_,i64>(10)?,
                "accepts": accepts,
                "created_at": r.get::<_,i64>(3)?,
                "idle_ttl_ns": r.get::<_,i64>(4)?,
                "max_events": r.get::<_,i64>(5)?,
                "spread": r.get::<_,bool>(6)?,
                "draining": r.get::<_,bool>(7)?,
                "pending": r.get::<_,i64>(8)?,
                "calls": r.get::<_,i64>(9)?
            }));
        }
        let (outbox, failed): (i64, i64) = self.tx.query_row(
            "SELECT count(*)-count(failure),count(failure) FROM outbox WHERE circle=?1",
            [&self.req.circle],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        Ok(json!({
            "version": env!("CARGO_PKG_VERSION"),
            "member": self.actor.label,
            "mesh": true,
            "home": self.req.circle,
            "hosted": hosted,
            "claims": self.claims()?,
            "placements": self.placements()?,
            "monitors": self.monitors()?,
            "outbox": outbox,
            "outbox_failed": failed
        }))
    }

    pub(super) fn register(&self, op: &str) -> Result<Value> {
        let r = self.req;
        if op == "set" {
            self.allow("publish")?;
            self.tx.execute(
                "INSERT OR REPLACE INTO registers VALUES(?1,?2,?3,?4,?5)",
                params![r.circle, r.name, r.value, self.actor.label, self.now],
            )?;
            return Ok(json!({"ok":true}));
        }
        self.allow("read")?;
        let (value, by, at): (String, String, i64) = self
            .tx
            .query_row(
                "SELECT value,author,at FROM registers WHERE circle=?1 AND name=?2",
                [&r.circle, &r.name],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?
            .context(Failure::Missing("unknown register"))?;
        Ok(json!({"circle":r.circle,"name":r.name,"value":value,"by":by,"at":at}))
    }

    pub(super) fn select_host(&self) -> Result<Value> {
        let r = self.req;
        let mut selected = String::new();
        if r.host.is_empty() {
            self.tx.execute(
                "DELETE FROM selections WHERE circle=?1 AND name=?2",
                [&r.circle, &r.name],
            )?;
        } else {
            let local: bool = self.tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM active_subjects WHERE circle=?1 AND name=?2)",
                [&r.circle, &r.name],
                |row| row.get(0),
            )?;
            ensure!(
                !local,
                Failure::Conflict("remove local hosting before selecting another host")
            );
            let members = self.ledger.live(self.at());
            let mut candidates = members
                .values()
                .filter(|m| m.name == r.host || m.peer.to_string() == r.host);
            let member = candidates.next().context("unknown host")?;
            ensure!(candidates.next().is_none(), "ambiguous host label");
            ensure!(
                member.peer != self.device.public().to_peer_id(),
                "declare a local subject instead"
            );
            self.ledger
                .authorize(
                    &member.chain,
                    &member.did,
                    "subject",
                    &r.name,
                    "host",
                    self.at(),
                )
                .context(Failure::Denied("host lacks authority"))?;
            selected = member.peer.to_string();
            self.tx.execute(
                "INSERT OR REPLACE INTO selections VALUES(?1,?2,?3)",
                params![r.circle, r.name, selected],
            )?;
        }
        Ok(json!({"circle":r.circle,"name":r.name,"host":selected}))
    }
}
