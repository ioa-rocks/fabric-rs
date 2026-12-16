//! Experimental, fixed three-voter Paxos. Each slot has a fresh prepare
//! phase. Callers serialize access to a voter and authenticate both ends
//! of every RPC. Trusted crash-recovery peers only, no rollback or cloning.
mod coordinator;
mod proposer;
#[cfg(test)]
mod simulation;
mod store;
#[cfg(test)]
mod tests;

use crate::{Checkpoint, MAX_PAYLOAD};
use anyhow::{Result, ensure};
use rusqlite::{Connection, Transaction};
use serde::{Deserialize, Serialize};

pub use coordinator::{Coordinated, Route, Submission};
pub use proposer::{Retry, Transport};

type Digest = [u8; 32];
type Project = fn(&Transaction<'_>, i64, &[u8]) -> Result<()>;

/// One durable voter per database. Keep application tables in this same
/// database. Only the projection may mutate them during normal operation.
pub struct Replica {
    db: Connection,
    group: Digest,
    members: [String; 3],
    local: usize,
    projection: Projection,
}

enum Projection {
    Direct(Project),
    Coordinated(Project),
}

#[cfg_attr(test, derive(Clone))]
#[derive(Serialize, Deserialize)]
pub struct Request {
    group: Digest,
    base: Checkpoint,
    action: Action,
}

#[cfg_attr(test, derive(Clone))]
#[derive(Serialize, Deserialize)]
enum Action {
    Prepare(i64),
    Accept(Vote),
    Learn(#[serde(with = "serde_bytes")] Vec<u8>),
}

#[derive(Clone, Serialize, Deserialize)]
struct Vote {
    ballot: i64,
    #[serde(with = "serde_bytes")]
    value: Vec<u8>,
}

#[cfg_attr(test, derive(Clone))]
#[derive(Serialize, Deserialize)]
pub struct Reply(Response);

#[cfg_attr(test, derive(Clone))]
#[derive(Serialize, Deserialize)]
enum Response {
    Promise(Option<Vote>),
    Accepted,
    Learned,
    Preempted(i64),
    Behind(Checkpoint),
    Decided(#[serde(with = "serde_bytes")] Vec<u8>),
}

impl Replica {
    /// Pins include voter order, which assigns unique ballot numbers.
    /// Creation and restart are distinct so missing state fails closed.
    pub fn create(
        db: Connection,
        resource: &str,
        incarnation: &str,
        members: [String; 3],
        local: &str,
        project: Project,
    ) -> Result<Self> {
        let mut replica = Self::configure(
            db,
            resource,
            incarnation,
            members,
            local,
            Projection::Direct(project),
        )?;
        replica.initialize()?;
        Ok(replica)
    }

    pub fn resume(
        db: Connection,
        resource: &str,
        incarnation: &str,
        members: [String; 3],
        local: &str,
        project: Project,
    ) -> Result<Self> {
        let replica = Self::configure(
            db,
            resource,
            incarnation,
            members,
            local,
            Projection::Direct(project),
        )?;
        replica.check_pins()?;
        Ok(replica)
    }

    fn configure(
        db: Connection,
        resource: &str,
        incarnation: &str,
        members: [String; 3],
        local: &str,
        projection: Projection,
    ) -> Result<Self> {
        ensure!(
            members[0] != members[1] && members[1] != members[2] && members[0] != members[2],
            "duplicate voter"
        );
        let local = members
            .iter()
            .position(|m| m == local)
            .ok_or_else(|| anyhow::anyhow!("unknown voter"))?;
        let mut hash = blake3::Hasher::new();
        hash.update(match projection {
            Projection::Direct(_) => b"fabric-replica/ordered/v1\0",
            Projection::Coordinated(_) => b"fabric-replica/coordinated/v1\0",
        });
        for part in [
            resource,
            incarnation,
            members[0].as_str(),
            &members[1],
            &members[2],
        ] {
            ensure!((1..=1024).contains(&part.len()), "invalid placement");
            hash.update(&(part.len() as u32).to_be_bytes());
            hash.update(part.as_bytes());
        }
        db.execute_batch("PRAGMA synchronous=FULL;")?;
        Ok(Self {
            db,
            group: hash.finalize().into(),
            members,
            local,
            projection,
        })
    }

    /// A local view can lag. Run execute with an empty plan before a
    /// current read and keep exclusive access through that read.
    pub fn local_view(&self) -> &Connection {
        &self.db
    }

    /// The authenticated peer comes from the transport, never from the frame.
    pub fn receive(&mut self, peer: &str, request: Request) -> Result<Reply> {
        let voter = self
            .members
            .iter()
            .position(|m| m == peer)
            .ok_or_else(|| anyhow::anyhow!("unknown voter"))?;
        ensure!(
            request.group == self.group && voter != self.local,
            "wrong placement or peer"
        );
        match &request.action {
            Action::Prepare(n) | Action::Accept(Vote { ballot: n, .. }) => {
                ensure!(*n > 0 && (*n % 3) as usize == voter, "wrong ballot owner")
            }
            Action::Learn(_) => {}
        }
        Ok(Reply(self.apply(request.base, request.action)?))
    }
}
