use super::{Action, Checkpoint, Replica, Reply, Request, Response, Vote};
use anyhow::{Result, bail, ensure};
use rusqlite::Connection;

/// Keep these distinct from permanent validation and storage failures.
#[derive(Debug)]
pub enum Retry {
    NoMajority,
    Uncertain,
    RecoveryLimit,
}

impl std::fmt::Display for Retry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NoMajority => "no up-to-date majority",
            Self::Uncertain => "uncertain commit, retry",
            Self::RecoveryLimit => "ordered recovery budget exhausted, retry",
        })
    }
}

impl std::error::Error for Retry {}

/// One bounded authenticated request/response. Return None on unreachable
/// peers. A reply must belong to this request, including after reconnect.
pub trait Transport {
    fn call(&mut self, peer: &str, request: Request)
    -> impl Future<Output = Result<Option<Reply>>>;
}

impl Replica {
    /// Select a partner for this slot. A lagging partner receives one
    /// committed slot at a time before it can vote on a newer prefix.
    async fn prepare(
        &mut self,
        net: &mut impl Transport,
        base: Checkpoint,
        ballot: i64,
    ) -> Result<(usize, Response)> {
        for offset in 1..=2 {
            let peer = (self.local + offset) % 3;
            for _ in 0..64 {
                match self.send(net, peer, base, Action::Prepare(ballot)).await? {
                    None => break,
                    Some(Response::Behind(after)) => {
                        let value = self.following(after)?;
                        match self.send(net, peer, after, Action::Learn(value)).await? {
                            None => break,
                            Some(Response::Learned | Response::Decided(_)) => {}
                            _ => bail!("unexpected catch-up reply"),
                        }
                    }
                    Some(reply) => return Ok((peer, reply)),
                }
            }
        }
        bail!(Retry::NoMajority)
    }

    async fn send(
        &mut self,
        net: &mut impl Transport,
        peer: usize,
        base: Checkpoint,
        action: Action,
    ) -> Result<Option<Response>> {
        Ok(net
            .call(
                &self.members[peer],
                Request {
                    group: self.group,
                    base,
                    action,
                },
            )
            .await?
            .map(|r| r.0))
    }

    /// First recover any vote a previous writer may have left behind.
    /// Plan only after two fresh promises report an empty slot. None acts
    /// as a read barrier. A failed operation may still commit, so retries
    /// must deduplicate by stable operation ID in the application.
    pub async fn execute(
        &mut self,
        net: &mut impl Transport,
        plan: impl FnOnce(&Connection) -> Result<Option<Vec<u8>>>,
    ) -> Result<Checkpoint> {
        let mut floor = 0;
        for _ in 0..64 {
            let base = self.checkpoint()?;
            let ballot = self.ballot(floor)?;
            let Response::Promise(local) = self.apply(base, Action::Prepare(ballot))? else {
                bail!("local voter busy")
            };
            let (peer, reply) = self.prepare(net, base, ballot).await?;
            let remote = match reply {
                Response::Decided(value) => {
                    self.apply(base, Action::Learn(value))?;
                    continue;
                }
                Response::Preempted(n) => {
                    floor = n;
                    continue;
                }
                Response::Promise(v) => v,
                _ => bail!("unexpected prepare reply"),
            };
            let prior = local.into_iter().chain(remote).max_by_key(|v| v.ballot);
            if let Some(vote) = prior {
                self.choose(
                    net,
                    peer,
                    base,
                    Vote {
                        ballot,
                        value: vote.value,
                    },
                )
                .await?;
                continue;
            }
            if let Some(value) = plan(&self.db)? {
                self.choose(net, peer, base, Vote { ballot, value }).await?;
            }
            return self.checkpoint();
        }
        bail!(Retry::RecoveryLimit)
    }

    async fn choose(
        &mut self,
        net: &mut impl Transport,
        peer: usize,
        base: Checkpoint,
        vote: Vote,
    ) -> Result<()> {
        ensure!(
            matches!(
                self.apply(base, Action::Accept(vote.clone()))?,
                Response::Accepted
            ),
            "local vote rejected"
        );
        ensure!(
            matches!(
                self.send(net, peer, base, Action::Accept(vote.clone()))
                    .await?,
                Some(Response::Accepted)
            ),
            Retry::Uncertain
        );
        // Two durable votes have chosen this value. If the learner misses
        // the notification, its next prepare recovers the decision.
        self.apply(base, Action::Learn(vote.value.clone()))?;
        let _ = self
            .send(net, peer, base, Action::Learn(vote.value))
            .await?;
        Ok(())
    }
}
