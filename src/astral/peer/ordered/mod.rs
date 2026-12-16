//! Explicit three-host placement. A separate protocol keeps a quorum
//! request from ever falling back to an ordinary single-host board.
mod client;
mod votes;
use super::{
    Network,
    wire::{Answer, MAX, Query},
};
use crate::{
    astral::{
        error::Failure,
        journal::{mirror, ordered},
        model::Request,
        placement::Manifest,
        signing::Actor,
    },
    auth, wire,
};
use anyhow::{Context, Result, ensure};
pub(in crate::astral) use client::run;
use fabric_replica::ordered::{Coordinated, Retry, Route, Submission};
use futures::{AsyncWriteExt, StreamExt};
use libp2p::{PeerId, Stream, StreamProtocol};
use libp2p_stream::IncomingStreams;
use serde::{Deserialize, Serialize};
use std::{sync::Arc, time::Duration};
use tokio::{sync::Mutex, task::JoinSet, time::timeout};

const CLIENT: StreamProtocol = StreamProtocol::new("/astral/ordered/client/1");
const VOTE: StreamProtocol = StreamProtocol::new("/astral/ordered/vote/1");
const FRAME: usize = fabric_replica::MAX_PAGE;
const DEADLINE: Duration = Duration::from_secs(12);

#[derive(Serialize, Deserialize)]
struct Call {
    #[serde(with = "serde_bytes")]
    query: Vec<u8>,
    campaign: Option<i64>,
    #[serde(with = "serde_bytes")]
    signature: Vec<u8>,
}

impl Call {
    fn digest(&self, manifest: &Manifest) -> [u8; 32] {
        let mut h = blake3::Hasher::new_derive_key("ioa.astral.ordered.operation.v1");
        h.update(manifest.journal.as_bytes());
        h.update(&[u8::from(self.campaign.is_some())]);
        h.update(&self.campaign.unwrap_or_default().to_be_bytes());
        h.update(&self.query);
        h.finalize().into()
    }
}

#[derive(Serialize, Deserialize)]
enum Response {
    Reply(Box<Answer>),
    Route(Route),
    Retry,
}

fn encode(msg: &impl Serialize) -> Result<Vec<u8>> {
    let mut bytes = vec![];
    ciborium::into_writer(msg, &mut bytes)?;
    ensure!(bytes.len() <= FRAME, "oversized ordered frame");
    Ok(bytes)
}

struct Host {
    net: Network,
    placement: Manifest,
    voters: [PeerId; 3],
    db: Arc<Mutex<Coordinated>>,
}

impl Network {
    pub(in crate::astral) fn start_ordered(
        &self,
        placement: Manifest,
        db: Coordinated,
        tasks: &mut JoinSet<()>,
    ) -> Result<()> {
        let voters = placement.voters()?;
        let host = Arc::new(Host {
            net: self.clone(),
            placement,
            voters,
            db: Arc::new(Mutex::new(db)),
        });
        let mut control = self.control.clone();
        tasks.spawn(host.clone().listen(control.accept(VOTE)?, true));
        tasks.spawn(host.listen(control.accept(CLIENT)?, false));
        Ok(())
    }
}

impl Host {
    async fn listen(self: Arc<Self>, mut incoming: IncomingStreams, votes: bool) {
        let mut tasks = JoinSet::new();
        loop {
            let next = tokio::select! {
                stream = incoming.next() => stream,
                _ = tasks.join_next(), if !tasks.is_empty() => continue,
            };
            let Some((peer, stream)) = next else { break };
            if tasks.len() >= 16 {
                continue;
            }
            let host = self.clone();
            if votes {
                if !self.voters.contains(&peer) || self.net.check(peer).is_err() {
                    continue;
                }
                tasks.spawn(async move {
                    let _ = timeout(DEADLINE, host.vote(peer, stream)).await;
                });
            } else if let Some(id) = self.net.visitors.id(peer) {
                tasks.spawn(async move {
                    let _ = timeout(DEADLINE, host.serve(peer, id, stream)).await;
                });
            }
        }
    }

    async fn serve(
        self: Arc<Self>,
        peer: PeerId,
        id: libp2p::swarm::ConnectionId,
        mut stream: Stream,
    ) -> Result<()> {
        let call: Call = auth::decode(&wire::read(FRAME, &mut stream).await?)?;
        let response = match self.execute(peer, id, call).await {
            Ok(r) => r,
            Err(e)
                if e.is::<Retry>()
                    || matches!(e.downcast_ref::<Failure>(), Some(Failure::Offline)) =>
            {
                Response::Retry
            }
            Err(e) => Response::Reply(Box::new(Answer::failure(e))),
        };
        wire::write(FRAME, &mut stream, encode(&response)?).await?;
        stream.close().await?;
        Ok(())
    }

    async fn execute(
        self: Arc<Self>,
        peer: PeerId,
        id: libp2p::swarm::ConnectionId,
        call: Call,
    ) -> Result<Response> {
        ensure!(call.query.len() <= MAX, "query too large");
        let query: Query = auth::decode(&call.query)?;
        let op = query.op.clone();
        let r = query.request()?;
        ensure!(
            matches!(
                op.as_str(),
                "append" | "board-read" | "board-commit" | "board-withdraw"
            ) && !r.reply,
            "unsupported ordered operation"
        );
        ensure!(
            r.name == self.placement.subject && r.circle == self.placement.circle,
            "wrong placement"
        );
        ensure!(
            op != "append" || !r.event.id.is_empty(),
            "event ID required"
        );
        r.validate(&op)?;
        let snapshot = self.net.snapshot();
        self.placement
            .authorize(&snapshot, self.net.local)
            .context(Failure::Offline)?;
        let actor = self
            .net
            .visitors
            .authorize((peer, id), &snapshot, &r, &op, auth::now()?)?;
        ensure!(
            auth::key(&actor.did)?.verify(&call.digest(&self.placement), &call.signature),
            "invalid ordered signature"
        );
        let mut db = self.db.clone().lock_owned().await;
        ensure!(self.net.visitors.id(peer) == Some(id), Failure::Offline);
        // Keep synchronous SQLite work off the swarm's task. The ordinary
        // Astral journal thread and other services never wait on this lock.
        let runtime = tokio::runtime::Handle::current();
        tokio::task::spawn_blocking(move || {
            runtime.block_on(async {
                let work = self.coordinate(&mut db, call.campaign, actor, &op, &r);
                timeout(Duration::from_secs(8), work)
                    .await
                    .context(Failure::Offline)?
            })
        })
        .await?
    }

    async fn coordinate(
        &self,
        db: &mut Coordinated,
        campaign: Option<i64>,
        actor: Arc<Actor>,
        op: &str,
        request: &Request,
    ) -> Result<Response> {
        let authority = mirror::authority_digest(&self.net.snapshot());
        let mut link = votes::Link {
            host: self,
            authority,
        };
        // Recovery may take multiple rounds. Check both the host and the
        // worker again against the ledger we will actually use for the plan.
        let current_ledger = || {
            let current = self.net.snapshot();
            ensure!(
                authority == mirror::authority_digest(&current),
                Failure::Offline
            );
            self.placement
                .authorize(&current, self.net.local)
                .context(Failure::Offline)?;
            Ok::<_, anyhow::Error>(current)
        };
        let plan = |conn: &rusqlite::Connection| {
            let current = current_ledger()?;
            actor.verify_envelope(
                request.principal.as_ref().context("missing proof")?,
                request,
                op,
                auth::now()?,
            )?;
            ordered::plan(conn, &self.net.key, &current, actor, op, request)
        };
        let reply = if let Some(term) = campaign {
            let route = db
                .campaign_if(&mut link, term, |conn| plan(conn).map(|_| ()))
                .await?;
            Response::Route(route)
        } else {
            let mut answer = None;
            let outcome = db
                .submit(&mut link, |conn| {
                    let (result, change) = plan(conn)?;
                    answer = Some(Answer::result(op, result)?);
                    Ok(change)
                })
                .await?;
            match outcome {
                Submission::Redirect(hint) => Response::Route(hint),
                Submission::Applied(_) => {
                    Response::Reply(Box::new(answer.context("missing result")?))
                }
            }
        };
        current_ledger()?;
        Ok(reply)
    }
}
