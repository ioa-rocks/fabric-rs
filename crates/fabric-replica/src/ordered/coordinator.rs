//! Demand-driven coordinator election. Electing a replacement is an ordinary
//! Paxos decision conditional on the last observed election slot. The winner
//! has no lease and must still obtain a fresh quorum for every operation.
#[cfg(test)]
mod tests;
use super::{Checkpoint, Project, Projection, Replica, Reply, Request, Transport};
use anyhow::{Result, bail, ensure};
use rusqlite::{Connection, Transaction, params};
use serde::{Deserialize, Serialize};

/// A routing hint inside one pinned placement. At term zero nobody has
/// been elected. Start with the first configured voter.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct Route {
    pub term: i64,
    pub voter: u8,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Submission {
    Redirect(Route),
    Applied(Checkpoint),
}

/// Uses a distinct placement digest so a plain voter cannot open the
/// database or interpret control records as application changes.
pub struct Coordinated(Replica);

const ELECTION: u8 = 0;
const CHANGE: u8 = 1;

// Both record types bind the proposer and predecessor term. The slot of
// a chosen election becomes its term, independent of application counters.
fn frame(tag: u8, voter: u8, term: i64, body: &[u8]) -> Vec<u8> {
    let mut value = Vec::with_capacity(10 + body.len());
    value.extend_from_slice(&[tag, voter]);
    value.extend_from_slice(&term.to_be_bytes());
    value.extend_from_slice(body);
    value
}

pub(super) fn initialize(tx: &Transaction<'_>) -> Result<()> {
    tx.execute_batch(
        "CREATE TABLE ordered_coordinator(
        singleton INTEGER PRIMARY KEY CHECK(singleton=1),
        term INTEGER NOT NULL CHECK(term>=0),
        voter INTEGER NOT NULL CHECK(voter BETWEEN 0 AND 2)
    );
    INSERT INTO ordered_coordinator VALUES(1,0,0);",
    )?;
    Ok(())
}

fn route(db: &Connection) -> Result<Route> {
    Ok(db.query_row(
        "SELECT term,voter FROM ordered_coordinator WHERE singleton=1",
        [],
        |r| {
            Ok(Route {
                term: r.get(0)?,
                voter: r.get(1)?,
            })
        },
    )?)
}

pub(super) fn apply(tx: &Transaction<'_>, slot: i64, value: &[u8], project: Project) -> Result<()> {
    ensure!(value.len() >= 10, "truncated coordinator record");
    let term = i64::from_be_bytes(value[2..10].try_into()?);
    let voter = value[1];
    let prior = route(tx)?;
    ensure!(
        term == prior.term && voter < 3,
        "wrong coordinator term or voter"
    );
    match value[0] {
        ELECTION => {
            ensure!(
                value.len() == 10 && slot > term && (term == 0 || prior.voter != voter),
                "invalid election"
            );
            tx.execute(
                "UPDATE ordered_coordinator SET term=?1,voter=?2 WHERE singleton=1",
                params![slot, voter],
            )?;
            Ok(())
        }
        CHANGE => {
            ensure!(
                term > 0 && voter == prior.voter,
                "change outside coordinator term"
            );
            project(tx, slot, &value[10..])
        }
        _ => bail!("invalid coordinator record"),
    }
}

impl Coordinated {
    pub fn create(
        db: Connection,
        resource: &str,
        incarnation: &str,
        members: [String; 3],
        local: &str,
        project: Project,
    ) -> Result<Self> {
        let mut replica = Replica::configure(
            db,
            resource,
            incarnation,
            members,
            local,
            Projection::Coordinated(project),
        )?;
        replica.initialize()?;
        Ok(Self(replica))
    }

    pub fn resume(
        db: Connection,
        resource: &str,
        incarnation: &str,
        members: [String; 3],
        local: &str,
        project: Project,
    ) -> Result<Self> {
        let replica = Replica::configure(
            db,
            resource,
            incarnation,
            members,
            local,
            Projection::Coordinated(project),
        )?;
        replica.check_pins()?;
        route(&replica.db)?;
        Ok(Self(replica))
    }

    pub fn receive(&mut self, peer: &str, request: Request) -> Result<Reply> {
        self.0.receive(peer, request)
    }

    /// This may be stale. It is only useful for locating a candidate.
    pub fn hint(&self) -> Result<Route> {
        route(&self.0.db)
    }

    pub fn local_view(&self) -> &Connection {
        self.0.local_view()
    }

    /// Call on the chosen candidate after the prior coordinator becomes
    /// unreachable. A delayed retry cannot replace a later winner.
    pub async fn campaign(
        &mut self,
        net: &mut impl Transport,
        expected_term: i64,
    ) -> Result<Route> {
        self.campaign_if(net, expected_term, |_| Ok(())).await
    }

    /// Validate the triggering operation against the recovered projection
    /// before allowing a client to cause a change of coordinator.
    pub async fn campaign_if(
        &mut self,
        net: &mut impl Transport,
        expected_term: i64,
        permit: impl FnOnce(&Connection) -> Result<()>,
    ) -> Result<Route> {
        ensure!(expected_term >= 0, "invalid expected term");
        let hint = self.hint()?;
        if hint.term > expected_term {
            return Ok(hint);
        }
        let me = self.0.local as u8;
        self.0
            .execute(net, |db| {
                let prior = route(db)?;
                if prior.term != expected_term || (prior.term > 0 && prior.voter == me) {
                    return Ok(None);
                }
                permit(db)?;
                Ok(Some(frame(ELECTION, me, prior.term, &[])))
            })
            .await?;
        self.hint()
    }

    /// Followers redirect immediately. The apparent coordinator must
    /// recover any missed elections before even invoking the application.
    pub async fn submit(
        &mut self,
        net: &mut impl Transport,
        plan: impl FnOnce(&Connection) -> Result<Option<Vec<u8>>>,
    ) -> Result<Submission> {
        let hint = self.hint()?;
        let me = self.0.local as u8;
        if hint.term == 0 || hint.voter != me {
            return Ok(Submission::Redirect(hint));
        }
        let mut redirect = None;
        let point = self
            .0
            .execute(net, |db| {
                let current = route(db)?;
                if current.voter != me {
                    redirect = Some(current);
                    return Ok(None);
                }
                Ok(plan(db)?.map(|value| frame(CHANGE, me, current.term, &value)))
            })
            .await?;
        Ok(match redirect {
            Some(route) => Submission::Redirect(route),
            None => Submission::Applied(point),
        })
    }
}
