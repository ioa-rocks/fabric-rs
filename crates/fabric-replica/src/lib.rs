//! Experimental one-writer feeds and fixed three-voter logs. Callers supply local pins, authenticated
//! peer identities and application transactions. No service starts here.
mod compact;
mod frame;
pub mod ordered;
mod store;
pub use frame::{Checkpoint, MAX_PAGE, MAX_PAYLOAD, MAX_RECORDS, Page};

use anyhow::{Result, ensure};
use rusqlite::{Connection, Transaction, params};

/// Resource names must include the owning circle and kind. One source
/// per feed allows an application to merge multiple independent writers.
#[derive(Clone, Copy)]
pub struct Scope<'a> {
    pub resource: &'a str,
    pub incarnation: &'a str,
    pub source: &'a str,
}

impl Scope<'_> {
    fn id(self) -> Result<[u8; 32]> {
        let mut hash = blake3::Hasher::new();
        hash.update(b"fabric-replica/scope/v1\0");
        for part in [self.resource, self.incarnation, self.source] {
            ensure!((1..=1024).contains(&part.len()), "invalid scope");
            hash.update(&(part.len() as u32).to_be_bytes());
            hash.update(part.as_bytes());
        }
        Ok(hash.finalize().into())
    }
}

#[derive(Debug)]
pub struct Status {
    pub local: Checkpoint,
    /// Last durable acknowledgment seen by the writer. A mirror has none.
    pub confirmed: Option<Checkpoint>,
    pub used: i64,
    pub budget: i64,
    pub last_error: Option<String>,
}

#[derive(Clone, Copy)]
pub struct Feed([u8; 32]);

impl Feed {
    /// Configure both endpoints locally. The peer cannot provision a
    /// feed, change its role, reset its incarnation or raise the budget.
    /// Budget counts retained record bytes including framing, excluding
    /// database overhead, transient WAL and the application's own tables.
    pub fn open(
        db: &Connection,
        scope: Scope,
        local: &str,
        mirror: &str,
        budget: i64,
    ) -> Result<Self> {
        ensure!(
            !mirror.is_empty() && mirror.len() <= 1024 && mirror != scope.source,
            "invalid mirror"
        );
        ensure!(local == scope.source || local == mirror, "unknown endpoint");
        ensure!(budget > 0, "positive budget required");
        db.execute_batch(include_str!("schema.sql"))?;
        let id = scope.id()?;
        let writing = local == scope.source;
        // Reopening a configured resource must preserve read transactions.
        if Self::configured(db, id, writing, mirror, budget)? {
            return Ok(Self(id));
        }
        db.execute(
            "INSERT INTO replica_feeds(id,resource,incarnation,source,mirror,writing,budget)
             VALUES(?1,?2,?3,?4,?5,?6,?7) ON CONFLICT DO NOTHING",
            params![
                id,
                scope.resource,
                scope.incarnation,
                scope.source,
                mirror,
                writing,
                budget
            ],
        )?;
        Self::resume(db, scope, local, mirror, budget)
    }

    /// Reopen only the exact existing configuration. Never create an empty
    /// history when an application expects previously committed records.
    pub fn resume(
        db: &Connection,
        scope: Scope,
        local: &str,
        mirror: &str,
        budget: i64,
    ) -> Result<Self> {
        ensure!(local == scope.source || local == mirror, "unknown endpoint");
        let id = scope.id()?;
        ensure!(
            Self::configured(db, id, local == scope.source, mirror, budget)?,
            "feed configuration mismatch"
        );
        Ok(Self(id))
    }

    fn configured(
        db: &Connection,
        id: [u8; 32],
        writing: bool,
        mirror: &str,
        budget: i64,
    ) -> Result<bool> {
        Ok(db.query_row(
            "SELECT EXISTS(SELECT 1 FROM replica_feeds
              WHERE id=?1 AND mirror=?2 AND writing=?3 AND budget=?4)",
            params![id, mirror, writing, budget],
            |row| row.get(0),
        )?)
    }

    /// Call inside the resource transaction. Propagate any error to roll
    /// back that transaction. No replica has confirmed the change yet.
    pub fn record(self, tx: &Connection, payload: &[u8]) -> Result<Checkpoint> {
        ensure!(
            !tx.is_autocommit(),
            "record requires a resource transaction"
        );
        let state = self.state(tx)?;
        ensure!(state.writing, "passive mirror");
        let point = self.head(tx)?.next(payload)?;
        self.insert(tx, point, payload)?;
        Ok(point)
    }

    pub fn status(self, db: &Connection) -> Result<Status> {
        let state = self.state(db)?;
        Ok(Status {
            local: self.head(db)?,
            confirmed: if state.writing {
                Some(self.at(db, state.confirmed)?)
            } else {
                None
            },
            used: state.used,
            budget: state.budget,
            last_error: state.error,
        })
    }

    /// Export a bounded suffix from the exact prefix supplied by the mirror.
    pub fn page(self, db: &Connection, peer: &str, after: Checkpoint) -> Result<Page> {
        ensure!(
            db.transaction_state(Some("main"))? != rusqlite::TransactionState::Write,
            "cannot export uncommitted changes"
        );
        let state = self.state(db)?;
        ensure!(state.writing && state.peer == peer, "unexpected mirror");
        self.track(db, || {
            ensure!(
                after.revision >= state.confirmed,
                "mirror behind confirmed revision"
            );
            self.verify(db, after)?;
            self.range(db, after)
        })
    }

    /// Stage a page inside an existing resource transaction. Return any
    /// error to the transaction owner. Acknowledge page.end() only AFTER
    /// the outer commit succeeds. Never perform external effects here.
    pub fn apply_in(
        self,
        tx: &Connection,
        peer: &str,
        page: &Page,
        mut project: impl FnMut(i64, &[u8]) -> Result<()>,
    ) -> Result<()> {
        ensure!(!tx.is_autocommit(), "apply requires a resource transaction");
        let state = self.state(tx)?;
        ensure!(!state.writing && state.peer == peer, "unexpected source");
        self.verify(tx, page.base)?;
        let head = self.head(tx)?;
        for (point, payload) in &page.records {
            if point.revision <= head.revision {
                self.verify(tx, *point)?;
                continue;
            }
            self.insert(tx, *point, payload)?;
            project(point.revision, payload)?;
        }
        self.error(tx, None)?;
        Ok(())
    }

    /// A single commit publishes both the projection and its checkpoint.
    /// The callback must confine side effects to this transaction.
    pub fn receive(
        self,
        db: &mut Connection,
        peer: &str,
        page: &Page,
        mut project: impl FnMut(&Transaction<'_>, i64, &[u8]) -> Result<()>,
    ) -> Result<Checkpoint> {
        let result: Result<Checkpoint> = (|| {
            let tx = db.transaction()?;
            self.apply_in(&tx, peer, page, |rev, data| project(&tx, rev, data))?;
            tx.commit()?;
            Ok(page.end())
        })();
        if let Err(ref err) = result {
            let _ = self.error(db, Some(&err.to_string()));
        }
        result
    }

    /// Persist a short local diagnostic for failures outside the library,
    /// such as a disconnect. Never pass raw peer data or secrets.
    pub fn report_failure(self, db: &Connection, reason: &str) -> Result<()> {
        self.error(db, Some(reason))
    }

    /// Recompute all retained digests and byte accounting on a stable read.
    /// This checks log consistency, not the application's projection.
    pub fn audit(self, db: &Connection) -> Result<Checkpoint> {
        let tx = db.unchecked_transaction()?;
        let state = self.state(&tx)?;
        let mut point = self.base(&tx)?;
        let mut used = 0i64;
        loop {
            let page = self.range(&tx, point)?;
            if page.is_empty() {
                break;
            }
            for (_, bytes) in &page.records {
                used = used
                    .checked_add(i64::try_from(frame::OVERHEAD + bytes.len())?)
                    .ok_or_else(|| anyhow::anyhow!("byte counter overflow"))?;
            }
            point = page.end();
        }
        ensure!(
            used == state.used && state.confirmed <= point.revision,
            "inconsistent feed counters"
        );
        tx.commit()?;
        Ok(point)
    }

    /// A read request is not a receipt. Even when no changes remain,
    /// require an explicit acknowledgment of the offered page endpoint.
    pub fn confirm(
        self,
        db: &Connection,
        peer: &str,
        offered: &Page,
        ack: Checkpoint,
    ) -> Result<()> {
        let state = self.state(db)?;
        ensure!(state.writing && state.peer == peer, "unexpected mirror");
        self.track(db, || {
            ensure!(ack == offered.end(), "acknowledgment mismatch");
            self.verify(db, ack)?;
            db.execute(
                "UPDATE replica_feeds SET confirmed=max(confirmed,?2),last_error=NULL WHERE id=?1",
                params![self.0, ack.revision],
            )?;
            Ok(())
        })
    }
}
