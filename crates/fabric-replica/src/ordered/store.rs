use super::{Action, Checkpoint, MAX_PAYLOAD, Projection, Replica, Response, Vote, coordinator};
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OptionalExtension, params};

fn head(db: &Connection, genesis: [u8; 32]) -> Result<Checkpoint> {
    Ok(db
        .query_row(
            "SELECT slot,digest FROM ordered_log ORDER BY slot DESC LIMIT 1",
            [],
            |r| {
                Ok(Checkpoint {
                    revision: r.get(0)?,
                    digest: r.get(1)?,
                })
            },
        )
        .optional()?
        .unwrap_or(Checkpoint {
            revision: 0,
            digest: genesis,
        }))
}

fn entry(db: &Connection, genesis: [u8; 32], base: Checkpoint) -> Result<Vec<u8>> {
    ensure!(
        base.revision >= 0 && base.revision < i64::MAX,
        "invalid position"
    );
    let prior = if base.revision == 0 {
        genesis
    } else {
        db.query_row(
            "SELECT digest FROM ordered_log WHERE slot=?1",
            [base.revision],
            |r| r.get(0),
        )?
    };
    ensure!(prior == base.digest, "different prefix");
    let (value, digest): (Vec<u8>, [u8; 32]) = db.query_row(
        "SELECT value,digest FROM ordered_log WHERE slot=?1",
        [base.revision + 1],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    ensure!(base.next(&value)?.digest == digest, "corrupt ordered entry");
    Ok(value)
}

impl Replica {
    pub(super) fn initialize(&mut self) -> Result<()> {
        let tx = self.db.transaction()?;
        tx.execute_batch(include_str!("schema.sql"))?;
        if matches!(self.projection, Projection::Coordinated(_)) {
            coordinator::initialize(&tx)?;
        }
        tx.execute(
            "INSERT INTO ordered_state(singleton,placement,voter) VALUES(1,?1,?2)",
            params![self.group, self.local as i64],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub(super) fn check_pins(&self) -> Result<()> {
        let matches: bool = self.db.query_row(
            "SELECT placement=?1 AND voter=?2 FROM ordered_state WHERE singleton=1",
            params![self.group, self.local as i64],
            |r| r.get(0),
        )?;
        ensure!(matches, "ordered placement changed");
        Ok(())
    }

    pub fn checkpoint(&self) -> Result<Checkpoint> {
        head(&self.db, self.group)
    }

    pub(super) fn following(&self, base: Checkpoint) -> Result<Vec<u8>> {
        entry(&self.db, self.group, base)
    }

    pub(super) fn ballot(&self, floor: i64) -> Result<i64> {
        let prior: i64 = self
            .db
            .query_row("SELECT promised FROM ordered_state", [], |r| r.get(0))?;
        // Reserve one residue modulo three per pinned proposer.
        (prior.max(floor) / 3 + 1)
            .checked_mul(3)
            .and_then(|n| n.checked_add(self.local as i64))
            .context("ballot overflow")
    }

    /// Respond only after the promise, vote or projection is durable.
    pub(super) fn apply(&mut self, base: Checkpoint, action: Action) -> Result<Response> {
        let tx = self.db.transaction()?;
        let current = head(&tx, self.group)?;
        if current.revision < base.revision {
            return Ok(Response::Behind(current));
        }
        if current.revision > base.revision {
            return Ok(Response::Decided(entry(&tx, self.group, base)?));
        }
        ensure!(current == base, "different prefix");
        let promised: i64 = tx.query_row("SELECT promised FROM ordered_state", [], |r| r.get(0))?;
        let response = match action {
            Action::Prepare(n) if n >= promised => {
                tx.execute("UPDATE ordered_state SET promised=?1", [n])?;
                let vote = tx
                    .query_row(
                        "SELECT accepted,value FROM ordered_state WHERE accepted IS NOT NULL",
                        [],
                        |r| {
                            Ok(Vote {
                                ballot: r.get(0)?,
                                value: r.get(1)?,
                            })
                        },
                    )
                    .optional()?;
                Response::Promise(vote)
            }
            Action::Accept(vote) if vote.ballot == promised => {
                ensure!(vote.value.len() <= MAX_PAYLOAD, "change too large");
                ensure!(
                    tx.execute(
                        "UPDATE ordered_state SET accepted=?1,value=?2
                    WHERE accepted IS NULL OR accepted<?1 OR (accepted=?1 AND value=?2)",
                        params![vote.ballot, vote.value]
                    )? == 1,
                    "conflicting vote"
                );
                Response::Accepted
            }
            Action::Prepare(_) | Action::Accept(_) => Response::Preempted(promised),
            Action::Learn(value) => {
                let next = base.next(&value)?;
                tx.execute(
                    "INSERT INTO ordered_log VALUES(?1,?2,?3)",
                    params![next.revision, next.digest, value],
                )?;
                match self.projection {
                    Projection::Direct(project) => project(&tx, next.revision, &value)?,
                    Projection::Coordinated(project) => {
                        coordinator::apply(&tx, next.revision, &value, project)?
                    }
                }
                tx.execute(
                    "UPDATE ordered_state SET promised=0,accepted=NULL,value=NULL",
                    [],
                )?;
                Response::Learned
            }
        };
        tx.commit()?;
        Ok(response)
    }
}
