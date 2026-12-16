//! Authenticated members can exchange routes. At a listed gate, a
//! standalone worker can present a signed grant for data operations.
//! Both paths recheck permissions against the current ledger.
mod mirror;
pub(super) mod ordered;
mod outbox;
mod registry;
mod routing;
mod visitors;
pub(super) mod worker;
pub(super) use visitors::Visitors;
pub(super) mod wire;

use super::{
    dispatch::{Local, waiting},
    error::Failure,
    model::Request,
    signing,
};
use crate::{auth, mesh::ledger::Ledger};
use anyhow::{Context, Result, ensure};
use futures::{AsyncWriteExt, StreamExt};
use libp2p::{PeerId, Stream, identity::Keypair};
use libp2p_stream::{Control, IncomingStreams};
use std::{
    collections::HashSet,
    sync::{Arc, atomic::AtomicUsize},
    time::{Duration, Instant},
};
use tokio::{
    sync::{Notify, watch},
    task::JoinSet,
    time::timeout,
};
use wire::{Answer, MAX, PROTOCOL, Query};

#[derive(Clone)]
pub(super) enum Caller {
    Member(PeerId),
    Worker(Arc<signing::Actor>),
}

#[derive(Clone)]
pub(super) struct Network {
    pub db: Local,
    pub visitors: Visitors,
    local: PeerId,
    key: Keypair,
    control: Control,
    ledger: watch::Receiver<Arc<Ledger>>,
    links: watch::Receiver<HashSet<PeerId>>,
    announce: Arc<Notify>,
    retry: Arc<Notify>,
    rotation: Arc<AtomicUsize>,
}

pub(super) struct Host {
    pub peer: PeerId,
    pub spread: bool,
    pub draining: bool,
}

impl Network {
    pub fn start(
        key: Keypair,
        mut control: Control,
        db: Local,
        ledger: watch::Receiver<Arc<Ledger>>,
        links: watch::Receiver<HashSet<PeerId>>,
        tasks: &mut JoinSet<()>,
    ) -> Result<Self> {
        let incoming = control.accept(PROTOCOL)?;
        let mirrors = control.accept(mirror::PROTOCOL)?;
        let net = Self {
            db,
            visitors: Visitors::default(),
            local: key.public().to_peer_id(),
            key,
            control,
            ledger,
            links,
            announce: Arc::new(Notify::new()),
            retry: Arc::new(Notify::new()),
            rotation: Arc::new(AtomicUsize::new(0)),
        };
        tasks.spawn(net.clone().listen(incoming));
        tasks.spawn(net.clone().listen_mirrors(mirrors));
        tasks.spawn(net.clone().push_mirrors());
        tasks.spawn(net.clone().refresh());
        tasks.spawn(net.clone().outbox());
        tasks.spawn(net.clone().monitors());
        Ok(net)
    }

    async fn monitors(self) {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        loop {
            tick.tick().await;
            match self
                .db
                .submit(|db, ledger, now| db.lapse(ledger, now))
                .await
            {
                Ok(true) => self.retry.notify_one(),
                Ok(false) => {}
                Err(e) => eprintln!("Astral heartbeat sweep: {e}"),
            }
        }
    }

    fn snapshot(&self) -> Arc<Ledger> {
        self.ledger.borrow().clone()
    }

    fn check(&self, peer: PeerId) -> Result<()> {
        ensure!(self.links.borrow().contains(&peer), Failure::Offline);
        let ledger = self.snapshot();
        let members = ledger.live(auth::now()?);
        for id in [self.local, peer] {
            let m = members
                .get(&id)
                .context(Failure::Denied("device inactive"))?;
            ensure!(
                ["publish", "host", "claim", "ack", "read"].iter().any(|v| m
                    .chain
                    .leaf()
                    .terms
                    .permits(v)),
                Failure::Denied("device lacks Astral access")
            );
        }
        Ok(())
    }

    async fn exchange(&self, peer: PeerId, raw: Vec<u8>) -> Result<Vec<u8>> {
        self.check(peer)?;
        let mut control = self.control.clone();
        let mut stream = control.open_stream(peer, PROTOCOL).await?;
        self.check(peer)?;
        crate::wire::write(MAX, &mut stream, raw).await?;
        Ok(crate::wire::read(MAX, &mut stream).await?)
    }

    async fn send(&self, peer: PeerId, query: Query) -> Result<Answer> {
        self.check(peer)?;
        let raw = wire::encode(&query)?;
        let response = timeout(Duration::from_secs(8), async {
            // Both journals return an existing lease to the same consumer.
            // Reading an outcome leaves it intact until explicit release.
            // Retry a lost response once, on this host and within this deadline.
            if matches!(query.op.as_str(), "claim" | "outcome") {
                match self.exchange(peer, raw.clone()).await {
                    Err(e) if !e.is::<Failure>() && self.links.borrow().contains(&peer) => {
                        tokio::time::sleep(Duration::from_millis(30)).await;
                    }
                    result => return result,
                }
            }
            self.exchange(peer, raw).await
        })
        .await
        .context(Failure::Offline)?
        .context(Failure::Offline)?;
        self.check(peer)?;
        let answer: Answer = auth::decode(&response)?;
        if !answer.err.is_empty() {
            return Err(Failure::remote(&answer.err));
        }
        Ok(answer)
    }

    async fn listen(self, mut incoming: IncomingStreams) {
        let mut workers = JoinSet::new();
        loop {
            tokio::select! {
                next = incoming.next() => {
                    let Some((peer, stream)) = next else { break };
                    if workers.len() >= 64 { continue }
                    let net = self.clone();
                    let visit = self.visitors.id(peer);
                    workers.spawn(async move {
                        let _ = timeout(Duration::from_secs(615), net.serve(peer, visit, stream)).await;
                    });
                }
                _ = workers.join_next(), if !workers.is_empty() => {}
            }
        }
    }

    async fn serve(
        &self,
        peer: PeerId,
        visit: Option<libp2p::swarm::ConnectionId>,
        mut stream: Stream,
    ) -> Result<()> {
        let raw = timeout(Duration::from_secs(5), crate::wire::read(MAX, &mut stream)).await??;
        let req: Query = auth::decode(&raw)?;
        let received = self.receive(peer, visit, req).await;
        if let Some(id) = visit
            && let Err(ref e) = received
            && matches!(
                e.downcast_ref::<Failure>(),
                Some(Failure::Denied("worker proof required"))
            )
        {
            self.visitors.reject(peer, id);
        }
        let response = received.unwrap_or_else(Answer::failure);
        let raw = wire::encode(&response).or_else(|e| wire::encode(&Answer::failure(e)))?;
        crate::wire::write(MAX, &mut stream, raw).await?;
        stream.close().await?;
        Ok(())
    }

    async fn receive(
        &self,
        peer: PeerId,
        visit: Option<libp2p::swarm::ConnectionId>,
        query: Query,
    ) -> Result<Answer> {
        // A member may finish its hello first. Keep the short wait for
        // registry exchange. Only a signed request may take the worker path.
        let worker = visit.filter(|_| query.principal.is_some() && query.op != "registry");
        if worker.is_none() {
            let mut links = self.links.clone();
            timeout(
                Duration::from_secs(2),
                links.wait_for(|set| set.contains(&peer)),
            )
            .await
            .context(Failure::Denied("member connection required"))??;
            self.check(peer)?;
        }
        if query.op == "registry" {
            ensure!(
                query.principal.is_none(),
                "only devices exchange placements"
            );
            self.learn(peer, query.registry).await?;
            return Ok(Answer {
                registry: self.hosted().await?,
                ..Default::default()
            });
        }
        let op = query.op.clone();
        let r = Arc::new(query.request()?);
        let caller = if let Some(id) = worker {
            let ledger = self.snapshot();
            let now = auth::now()?;
            let live = ledger.live(now);
            let me = live
                .get(&self.local)
                .context(Failure::Denied("inactive gate"))?;
            ensure!(
                me.chain.leaf().terms.permits("host"),
                Failure::Denied("hosting disabled")
            );
            let grant = self.visitors.authorize((peer, id), &ledger, &r, &op, now)?;
            if op == "present" {
                return Ok(Answer::default());
            }
            Caller::Worker(grant)
        } else {
            Caller::Member(peer)
        };
        let until = Instant::now() + Duration::from_secs(r.timeout_s.into());
        loop {
            if let Some(id) = worker {
                ensure!(self.visitors.id(peer) == Some(id), Failure::Offline);
            } else {
                self.check(peer)?;
            }
            let changed = self.db.notify.notified();
            let result = self
                .db
                .execute(&op, r.clone(), Some(caller.clone()))
                .await?;
            if matches!(op.as_str(), "heartbeat" | "watch") {
                self.retry.notify_one();
            }
            if !waiting(&op, &result) || Instant::now() >= until {
                return Answer::result(&op, result);
            }
            let delay = until
                .saturating_duration_since(Instant::now())
                .min(Duration::from_secs(1));
            let _ = timeout(delay, changed).await;
        }
    }

    fn verify_outcome(&self, answer: &Answer, req: &Request) -> Result<()> {
        let Some(reply) = &answer.outcome else {
            return Ok(());
        };
        reply.verify_reply(&req.circle, &req.name, &req.event_id, &reply.signer)?;
        let now = auth::now()?;
        let ledger = self.snapshot();
        if answer.chain.is_empty() {
            let peer = auth::key(&reply.signer)?.to_peer_id();
            let members = ledger.live(now);
            let signer = members.get(&peer).context("unknown signer")?;
            ledger.authorize(
                &signer.chain,
                &reply.signer,
                "subject",
                &req.name,
                "claim",
                now,
            )
        } else {
            signing::check_claim(&ledger, &answer.chain, &reply.signer, &req.name, now)
        }
    }
}
