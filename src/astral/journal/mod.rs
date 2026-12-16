//! One database per workspace. Each operation checks current authority
//! and commits a single transaction before sending any success response.
mod board;
mod calls;
mod delivery;
pub(in crate::astral) mod mirror;
mod monitor;
pub(super) mod ordered;
mod outbox;
mod placement;
mod publishers;
#[cfg(test)]
mod replication;
mod subjects;
use super::{model::Request, peer::Caller, signing::Actor};
use crate::astral::error::Failure;
use crate::mesh::ledger::Ledger;
use anyhow::{Context, Result, bail, ensure};
use libp2p::identity::Keypair;
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Arc;

const SECOND: i64 = 1_000_000_000;
pub(super) struct Journal {
    pub(super) db: Connection,
    ordered_subject: Option<String>,
    device: Keypair,
}

pub(super) struct Operation<'a> {
    tx: Transaction<'a>,
    capture: Option<std::cell::RefCell<Option<mirror::changes::Change>>>,
    ledger: &'a Ledger,
    device: &'a Keypair,
    actor: Arc<Actor>,
    now: i64,
    sub: i64,
    req: &'a Request,
    remote: bool,
    resource: String,
}

impl Journal {
    pub fn open(path: &Path, device: Keypair) -> Result<Self> {
        let db = Connection::open(path)?;
        db.execute_batch(include_str!("schema.sql"))?;
        Ok(Self {
            db,
            device,
            ordered_subject: None,
        })
    }

    // Keep the same name from accepting writes through a second, ordinary
    // journal. A placement never implicitly upgrades an existing subject.
    pub(super) fn reserve_ordered(&mut self, name: &str) -> Result<()> {
        let taken: bool = self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM subjects WHERE name=?1)
             OR EXISTS(SELECT 1 FROM mirror_sessions WHERE name=?1)",
            [name],
            |row| row.get(0),
        )?;
        ensure!(!taken, "ordered subject already used by the local journal");
        self.ordered_subject = Some(name.to_owned());
        Ok(())
    }

    pub fn sweep(&mut self, now: i64) -> Result<()> {
        let tx = self.db.transaction()?;
        tx.execute(
            "DELETE FROM origins WHERE touched<=?1",
            [now - 86400 * SECOND],
        )?;
        tx.execute("DELETE FROM calls WHERE touched<=?1", [now - 600 * SECOND])?;
        tx.execute("DELETE FROM leases WHERE deadline<=?1", [now])?;
        tx.execute(
            "DELETE FROM withdrawn_publishers WHERE expires<=?1",
            [now / SECOND],
        )?;
        tx.execute(
            "DELETE FROM mirror_items WHERE expires<=?1
            AND name NOT IN (SELECT name FROM mirror_sessions JOIN mirror_prepared USING(session))",
            [now / SECOND],
        )?;
        tx.execute("DELETE FROM expired WHERE at<?1", [now - 86400 * SECOND])?;
        tx.execute("INSERT OR REPLACE INTO expired SELECT circle,name,?1 FROM subjects WHERE idle>0 AND touched<=?1-idle",[now])?;
        tx.execute(
            "DELETE FROM subjects WHERE idle>0 AND touched<=?1-idle",
            [now],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn run(
        &mut self,
        ledger: &Ledger,
        op: &str,
        req: &Request,
        now: i64,
        remote: Option<Caller>,
    ) -> Result<Value> {
        let at = (now / SECOND) as u64;
        ensure!(req.circle == ledger.root, "unknown circle");
        req.validate(op)?;
        ensure!(
            self.ordered_subject.as_deref() != Some(req.name.as_str()),
            Failure::Conflict("use the signed ordered placement for this subject")
        );
        if !matches!(op, "status" | "hosts" | "mirror-fence") {
            ensure!(
                mirror::fence(&self.db, req)?.is_none(),
                Failure::Conflict("board writer fenced")
            );
        }
        if op.starts_with("mirror-") {
            ensure!(
                remote.is_none() && req.principal.is_none(),
                "local operator only"
            );
            return self.mirror_control(ledger, op, req, at);
        }
        let live = ledger.live(at);
        let me = live
            .get(&self.device.public().to_peer_id())
            .context(Failure::Denied("local device inactive"))?;
        let resource = req.resource(op);
        let actor = match &remote {
            Some(Caller::Worker(worker)) => {
                // The stream already verified this exact request's signature.
                // Recheck current scope on the writer before any lookup or mutation.
                worker
                    .authorize(ledger, req, op, at)
                    .context(Failure::Denied("worker grant withdrawn"))?;
                worker.clone()
            }
            Some(Caller::Member(peer)) => {
                Arc::new(super::signing::actor(ledger, *peer, req, op, at)?)
            }
            None => Arc::new(super::signing::actor(ledger, me.peer, req, op, at)?),
        };
        if remote.is_some() {
            ensure!(
                super::peer::wire::data_op(op),
                Failure::Denied("operator endpoint")
            );
        }
        if !matches!(op, "status" | "hosts") {
            ledger
                .authorize(&me.chain, &me.did, "subject", &resource, "host", at)
                .context(Failure::Denied("permission denied to host"))?;
        }
        let tx = self.db.transaction()?;
        let mut action = Operation {
            capture: None,
            tx,
            ledger,
            device: &self.device,
            actor,
            now,
            resource,
            sub: 0,
            remote: remote.is_some(),
            req,
        };
        let result = action.execute(op)?;
        if matches!(op, "subjects" | "drain" | "remove") {
            action.mirror_settings(op)?;
        }
        action.tx.commit()?;
        Ok(result)
    }
}

impl Operation<'_> {
    fn at(&self) -> u64 {
        (self.now / SECOND) as u64
    }
    fn allow(&self, verb: &str) -> Result<()> {
        self.actor
            .allowed(self.ledger, &self.resource, verb, self.at())
            .context(Failure::Denied("permission denied"))
    }

    fn execute(&mut self, op: &str) -> Result<Value> {
        let r = self.req;
        match op {
            "status" => return self.status(),
            "subjects" => return self.declare(),
            "hosts" => return self.select_host(),
            "watch" | "heartbeat" => return self.monitor(op),
            "set" | "get" => return self.register(op),
            _ => {}
        }
        let (sub, board): (i64, bool) = match self
            .tx
            .query_row(
                "SELECT id,delivery='board' FROM subjects WHERE circle=?1 AND name=?2",
                [&r.circle, &r.name],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?
        {
            Some(id) => id,
            None => {
                let expired: bool = self.tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM expired WHERE circle=?1 AND name=?2)",
                    [&r.circle, &r.name],
                    |row| row.get(0),
                )?;
                if expired {
                    bail!(Failure::Gone("subject expired"))
                }
                bail!(Failure::Missing("unknown subject"))
            }
        };
        self.sub = sub;
        if board {
            ensure!(
                matches!(
                    op,
                    "board-read"
                        | "board-commit"
                        | "board-withdraw"
                        | "append"
                        | "drain"
                        | "remove"
                ) && !r.reply,
                Failure::Conflict("boards accept one-way posts and independent readers")
            );
        } else {
            ensure!(
                !matches!(op, "board-read" | "board-commit" | "board-withdraw"),
                Failure::Denied("not a board")
            );
        }
        let result = match op {
            "remove" => {
                self.tx
                    .execute("DELETE FROM subjects WHERE id=?1", [self.sub])?;
                json!({"ok":true})
            }
            "drain" => {
                self.tx.execute(
                    "UPDATE subjects SET draining=?2 WHERE id=?1",
                    params![self.sub, !r.off],
                )?;
                json!({"ok":true})
            }
            "append" => self.append(board)?,
            "board-withdraw" => self.withdraw_publisher()?,
            "board-read" | "board-commit" => self.board(op)?,
            "claim" => self.claim()?,
            "complete" | "ack" => self.finish(op)?,
            "outcome" | "release" => self.collect(op)?,
            "wait" => {
                self.allow("claim")?;
                let pending: bool = self.tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM events WHERE subject=?1 AND acked_by IS NULL)",
                    [self.sub],
                    |row| row.get(0),
                )?;
                json!({"woke":if pending{"mail"}else{"timeout"}})
            }
            "read" | "cursor" => self.read(op)?,
            _ => bail!("unknown operation"),
        };
        self.tx.execute(
            "UPDATE subjects SET touched=?2 WHERE id=?1",
            params![self.sub, self.now],
        )?;
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abandoned_call_expires_but_work_survives_until_subject_expiry() -> Result<()> {
        let mut journal = Journal::open(Path::new(":memory:"), Keypair::generate_ed25519())?;
        journal.db.execute_batch("
            INSERT INTO subjects(id,circle,name,delivery,accepts,created,touched,idle,capacity,spread)
              VALUES(1,'circle','subject:jobs','shared','[]',0,0,900000000000,0,0);
            INSERT INTO events VALUES(1,1,'job','{}',NULL);
            INSERT INTO calls(subject,id,caller,touched) VALUES(1,'job','caller',0);
            INSERT INTO leases VALUES(1,'job','worker',X'00','worker',30000000000);
        ")?;
        let count = |journal: &Journal, table: &str| -> Result<i64> {
            Ok(journal
                .db
                .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                    row.get(0)
                })?)
        };
        journal.sweep(599 * SECOND)?;
        assert_eq!(count(&journal, "leases")?, 0);
        assert_eq!(count(&journal, "calls")?, 1);
        journal.sweep(600 * SECOND)?;
        assert_eq!(count(&journal, "calls")?, 0);
        assert_eq!(count(&journal, "events")?, 1);
        journal.sweep(900 * SECOND)?;
        assert_eq!(count(&journal, "events")?, 0);
        assert_eq!(count(&journal, "expired")?, 1);
        Ok(())
    }
}
