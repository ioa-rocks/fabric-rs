//! Per-address diagnostics are independent of AutoNAT v1 and never
//! change advertisements, relay selection or membership.
mod client;
mod protocol;
mod server;

use super::Mesh;
use crate::gate::direct_ip;
use anyhow::Result;
use futures::StreamExt;
use libp2p::{PeerId, Stream, swarm::ConnectionId};
use libp2p_stream::{Control, IncomingStreams};
use std::{collections::HashMap, time::Duration};
use tokio::{
    task::JoinSet,
    time::{Instant, timeout},
};

pub(super) struct Checks {
    control: Control,
    requests: Option<IncomingStreams>,
    callbacks: IncomingStreams,
    workers: JoinSet<()>,
    probes: JoinSet<Option<bool>>,
    cooldown: HashMap<PeerId, Instant>,
    pub incoming: HashMap<PeerId, ConnectionId>,
    pub client: client::Client,
}

pub(super) enum Event {
    Request(PeerId, Stream),
    Callback(PeerId, Stream),
    Result(Option<bool>),
}

impl Checks {
    pub fn new(mut control: Control, relay: bool) -> Result<Self> {
        Ok(Self {
            requests: relay
                .then(|| control.accept(protocol::REQUEST))
                .transpose()?,
            callbacks: control.accept(protocol::BACK)?,
            workers: JoinSet::new(),
            probes: JoinSet::new(),
            cooldown: HashMap::new(),
            incoming: HashMap::new(),
            client: client::Client::default(),
            control,
        })
    }

    pub async fn next(&mut self) -> Event {
        loop {
            tokio::select! {
                Some((peer, stream)) = self.callbacks.next() => return Event::Callback(peer, stream),
                Some((peer, stream)) = async { self.requests.as_mut()?.next().await },
                    if self.requests.is_some() => return Event::Request(peer, stream),
                Some(result) = self.probes.join_next(), if !self.probes.is_empty() =>
                    return Event::Result(result.unwrap_or(None)),
                _ = self.workers.join_next(), if !self.workers.is_empty() => {}
            }
        }
    }
}

impl Mesh {
    pub(super) fn check_addresses(&mut self) {
        let gate = &self.node.swarm.behaviour().gate;
        let checks = &mut self.checks;
        checks.client.candidates.clear();
        for (id, link) in &self.links {
            if !link.verified || link.relayed || !gate.policy.oracles.contains(&link.peer) {
                continue;
            }
            let (Some(observed), Some(source)) = (link.observed, gate.direct_member_ip(id)) else {
                continue;
            };
            let oracle = client::Oracle {
                peer: link.peer,
                source,
                connection: *id,
            };
            // Only offer advertised ports on the IP this pin observed.
            for addr in &self.advertised {
                let Some(ip) = direct_ip(addr) else { continue };
                if ip.is_ipv4() != observed.is_ipv4() || ip.is_loopback() != observed.is_loopback()
                {
                    continue;
                }
                if let Some(candidate) = addr.replace(0, |_| Some(observed.into())) {
                    checks
                        .client
                        .candidates
                        .entry(candidate)
                        .and_modify(|p| *p = (*p).min(oracle))
                        .or_insert(oracle);
                }
            }
        }
        if let Some(probe) = checks.client.start(checks.control.clone()) {
            checks.probes.spawn(probe);
        }
    }

    pub(super) fn check_event(&mut self, event: Event) {
        let checks = &mut self.checks;
        match event {
            Event::Result(result) => {
                checks.incoming.clear();
                checks.client.finish(result);
            }
            Event::Callback(peer, stream) => {
                if checks.workers.len() < 8
                    && checks.incoming.remove(&peer).is_some()
                    && let Some(callback) = checks.client.accept(stream)
                {
                    checks.workers.spawn(async move {
                        let _ = timeout(Duration::from_secs(3), callback).await;
                    });
                }
            }
            Event::Request(peer, stream) => {
                let now = Instant::now();
                checks.cooldown.retain(|_, until| *until > now);
                if checks.workers.len() >= 4 || checks.cooldown.contains_key(&peer) {
                    return;
                }
                let gate = &self.node.swarm.behaviour().gate;
                let Some(ip) = self
                    .links
                    .iter()
                    .filter(|(_, l)| {
                        l.peer == peer && l.verified && !l.relayed && gate.policy.member(&peer)
                    })
                    .find_map(|(id, _)| gate.direct_member_ip(id))
                else {
                    return;
                };
                checks.cooldown.insert(peer, now + Duration::from_secs(4));
                checks.workers.spawn(async move {
                    let _ = timeout(Duration::from_secs(10), server::serve(peer, ip, stream)).await;
                });
            }
        }
    }
}

pub(super) fn observed(info: &libp2p::identify::Info) -> Option<std::net::IpAddr> {
    if !info.protocols.contains(&protocol::REQUEST) {
        return None;
    }
    direct_ip(&info.observed_addr).filter(|ip| !ip.is_multicast() && !ip.is_unspecified())
}
