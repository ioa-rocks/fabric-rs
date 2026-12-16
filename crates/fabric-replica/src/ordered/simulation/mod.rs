//! Reproducible interleavings of the real SQLite-backed voters.
//! No sleeps, network sockets, or simulated consensus implementation.
mod driver;
mod history;
mod network;

use super::{Action, Replica, Reply, Response, Retry};
use anyhow::{Context, Result, ensure};
use driver::Running;
use history::History;
use network::{Message, Network, Packet};
use rusqlite::{Connection, Transaction, params};
use std::task::Poll;

const TIMEOUT: usize = 9;
const WITHDRAW: u8 = 0;

fn names() -> [String; 3] {
    ["a", "b", "c"].map(str::to_owned)
}

/// Two publishers. Zero withdraws the publisher of odd IDs. Repeated
/// commands with the same ID must have exactly one effect.
#[derive(Clone, Copy, Debug)]
enum Operation {
    Read,
    Write(u8),
}

impl Operation {
    fn blocked(id: u8, items: &[u8]) -> bool {
        id % 2 == 1 && items.contains(&WITHDRAW)
    }

    fn plan(self, db: &Connection) -> Result<Option<Vec<u8>>> {
        let Self::Write(id) = self else {
            return Ok(None);
        };
        let items = history::read(db)?;
        Ok((!items.contains(&id) && !Self::blocked(id, &items)).then(|| vec![id]))
    }
}

fn project(tx: &Transaction<'_>, slot: i64, value: &[u8]) -> Result<()> {
    ensure!(value.len() == 1, "invalid effect");
    tx.execute("INSERT INTO effects VALUES(?1,?2)", params![slot, value[0]])?;
    Ok(())
}

#[derive(Default)]
struct Voter {
    idle: Option<Replica>,
    running: Option<Running>,
    acknowledged: bool,
}

struct Lab {
    voters: [Voter; 3],
    dir: tempfile::TempDir,
    history: History,
    net: Network,
    next_rpc: usize,
    trace: Vec<String>,
}

impl Lab {
    fn new(seed: u64) -> Result<Self> {
        let mut lab = Self {
            dir: tempfile::tempdir()?,
            voters: Default::default(),
            history: History::default(),
            net: Network::new(seed),
            next_rpc: 0,
            trace: vec![],
        };
        for (n, name) in names().iter().enumerate() {
            let db = Connection::open(lab.dir.path().join(name))?;
            db.execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE effects(slot INTEGER PRIMARY KEY,id INTEGER UNIQUE NOT NULL)")?;
            lab.voters[n].idle = Some(Replica::create(
                db,
                "simulation",
                "1",
                names(),
                name,
                project,
            )?);
        }
        Ok(lab)
    }

    fn restart(&mut self, n: usize) -> Result<()> {
        self.trace.push(format!("{} restart {n}", self.net.tick));
        // Drop any proposer suspended at an RPC. Keep in-flight traffic.
        self.voters[n] = Voter::default();
        let name = &names()[n];
        let db = Connection::open(self.dir.path().join(name))?;
        self.history.check(&db)?;
        self.voters[n].idle = Some(Replica::resume(
            db,
            "simulation",
            "1",
            names(),
            name,
            project,
        )?);
        self.net.counts.restarts += 1;
        Ok(())
    }

    fn launch(&mut self, n: usize, op: Operation) -> Result<()> {
        self.trace.push(format!("{} {n} {op:?}", self.net.tick));
        let replica = self.voters[n].idle.take().context("busy proposer")?;
        self.voters[n].running = Some(Running::new(replica, op, self.history.minimum()));
        self.advance(n, None)
    }

    fn advance(&mut self, n: usize, answer: Option<Reply>) -> Result<()> {
        let task = self.voters[n]
            .running
            .as_mut()
            .context("missing proposer")?;
        match task.advance(answer) {
            Poll::Pending => {
                let (to, request) = task.request();
                self.next_rpc += 1;
                task.rpc = self.next_rpc;
                task.deadline = self.net.tick + TIMEOUT;
                self.net.send(Packet {
                    from: n,
                    to,
                    rpc: task.rpc,
                    message: Message::Call(request),
                });
            }
            Poll::Ready((replica, result)) => {
                let acknowledged = result.is_ok();
                match result {
                    Ok(point) => {
                        self.history.finish(
                            replica.local_view(),
                            task.op,
                            task.minimum_revision,
                            point,
                        )?;
                        self.net.counts.successes += 1;
                    }
                    Err(e) if e.is::<Retry>() => {
                        self.history.check(replica.local_view())?;
                        self.net.counts.retries += 1;
                    }
                    Err(e) => return Err(e),
                }
                self.voters[n] = Voter {
                    idle: Some(replica),
                    running: None,
                    acknowledged,
                };
            }
        }
        Ok(())
    }

    fn deliver(&mut self, packet: Packet) -> Result<()> {
        let Packet {
            from,
            to,
            rpc,
            message,
        } = packet;
        match message {
            Message::Answer(reply) => {
                // An old response must never satisfy a new call after restart.
                if self.voters[to]
                    .running
                    .as_ref()
                    .is_some_and(|t| t.rpc == rpc)
                {
                    self.advance(to, Some(reply))?;
                } else {
                    self.net.counts.late += 1;
                }
            }
            Message::Call(request) => {
                let Some(replica) = self.voters[to].idle.as_mut() else {
                    // The current voter API serializes proposals and votes.
                    self.net.counts.drops += 1;
                    return Ok(());
                };
                let reply = replica.receive(&names()[from], request.clone())?;
                if let (Action::Accept(vote), Response::Accepted) = (request.action, &reply.0) {
                    self.history.accepted(request.base, &vote.value)?;
                    self.net.counts.votes += 1;
                }
                self.history.check(replica.local_view())?;
                self.net.send(Packet {
                    from: to,
                    to: from,
                    rpc,
                    message: Message::Answer(reply),
                });
            }
        }
        Ok(())
    }

    fn tick(&mut self) -> Result<()> {
        for packet in self.net.take_due() {
            self.deliver(packet)?;
        }
        for n in 0..3 {
            if self.voters[n]
                .running
                .as_ref()
                .is_some_and(|t| t.deadline <= self.net.tick)
            {
                self.net.counts.timeouts += 1;
                self.advance(n, None)?;
            }
        }
        Ok(())
    }

    fn settle(&mut self) -> Result<()> {
        for _ in 0..256 {
            if self.voters.iter().all(|v| v.idle.is_some()) {
                return Ok(());
            }
            self.tick()?;
        }
        anyhow::bail!("proposers failed to return after network healed")
    }

    fn serial(&mut self, n: usize, op: Operation) -> Result<()> {
        let before = self.net.counts.successes;
        self.launch(n, op)?;
        self.settle()?;
        ensure!(
            self.net.counts.successes == before + 1,
            "no progress after healing"
        );
        Ok(())
    }
}

mod scenarios;
