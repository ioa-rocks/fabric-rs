//! The relay client renews leases. We choose whom to reserve with, bound
//! pending + active listeners, and replace failed or ineligible ones.
use std::{collections::HashMap, time::Duration};

use anyhow::{Result, bail, ensure};
use libp2p::{
    Multiaddr, PeerId, Swarm, core::transport::ListenerId, multiaddr::Protocol, swarm::ConnectionId,
};
use tokio::time::Instant;

use crate::{Behaviour, gate::direct_ip};

const RETRY: Duration = Duration::from_secs(15);
const RESERVE_TIMEOUT: Duration = Duration::from_secs(30);

pub(crate) fn split_pin(mut addr: Multiaddr) -> Result<(PeerId, Multiaddr)> {
    let Some(Protocol::P2p(peer)) = addr.pop() else {
        bail!("lighthouse address must end in /p2p/PEER_ID");
    };
    ensure!(
        is_direct(&addr),
        "expected direct TCP or QUIC address, got {addr}"
    );
    Ok((peer, addr))
}

pub(crate) fn is_direct(addr: &Multiaddr) -> bool {
    direct_ip(addr).is_some_and(|ip| !ip.is_unspecified() && !ip.is_multicast())
        && has_transport(addr)
}

pub(crate) fn has_transport(addr: &Multiaddr) -> bool {
    let mut protocols = addr.iter().skip(1);
    matches!(
        (protocols.next(), protocols.next(), protocols.next()),
        (Some(Protocol::Tcp(1..)), None, None)
            | (Some(Protocol::Udp(1..)), Some(Protocol::QuicV1), None)
    )
}

struct Reservation {
    listener: ListenerId,
    // A NewListenAddr confirms the reservation and clears this deadline.
    deadline: Option<Instant>,
}

#[derive(Default)]
pub(crate) struct AutoRelay {
    pub pins: Vec<(PeerId, Multiaddr)>,
    discovered: HashMap<ConnectionId, (PeerId, Multiaddr)>,
    slots: HashMap<PeerId, Reservation>,
    cooldown: HashMap<PeerId, Instant>,
    limit: usize,
    pub public: bool,
}

impl AutoRelay {
    pub fn new(limit: usize) -> Self {
        Self {
            limit,
            ..Default::default()
        }
    }

    pub fn observe(&mut self, id: ConnectionId, peer: PeerId, addr: Option<Multiaddr>) {
        self.discovered.remove(&id);
        if let Some(addr) = addr.filter(is_direct) {
            self.discovered.insert(id, (peer, addr));
        }
    }

    pub fn listening(&mut self, id: ListenerId) {
        for slot in self.slots.values_mut().filter(|s| s.listener == id) {
            slot.deadline = None;
        }
    }

    pub fn reserved(&self, peer: &PeerId) -> bool {
        self.slots.get(peer).is_some_and(|s| s.deadline.is_none())
    }

    pub fn closed(&mut self, id: ListenerId, now: Instant) {
        self.slots.retain(|peer, slot| {
            if slot.listener != id {
                return true;
            }
            self.cooldown.insert(*peer, now + RETRY);
            false
        });
    }

    pub fn reconcile(&mut self, swarm: &mut Swarm<Behaviour>, now: Instant) {
        let policy = &swarm.behaviour().gate.policy;
        let candidates: Vec<_> = self
            .pins
            .iter()
            .chain(self.discovered.values())
            .filter(|(peer, _)| !self.public && policy.member(peer))
            .cloned()
            .collect();
        self.cooldown.retain(|_, until| now < *until);
        self.slots.retain(|peer, slot| {
            let timeout = slot.deadline.is_some_and(|deadline| now >= deadline);
            if !timeout && candidates.iter().any(|(p, _)| p == peer) {
                return true;
            }
            swarm.remove_listener(slot.listener);
            if timeout {
                self.cooldown.insert(*peer, now + RETRY);
            }
            false
        });
        for (peer, addr) in candidates {
            if self.slots.len() >= self.limit {
                break;
            }
            if self.slots.contains_key(&peer) || self.cooldown.contains_key(&peer) {
                continue;
            }
            let route = addr.with(Protocol::P2p(peer)).with(Protocol::P2pCircuit);
            match swarm.listen_on(route) {
                Ok(listener) => {
                    self.slots.insert(
                        peer,
                        Reservation {
                            listener,
                            deadline: Some(now + RESERVE_TIMEOUT),
                        },
                    );
                }
                Err(_) => {
                    self.cooldown.insert(peer, now + RETRY);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Config, Node};
    use libp2p::identity::Keypair;

    #[test]
    fn pins_require_concrete_addresses() {
        let peer = PeerId::random();
        for invalid in [
            "/ip4/127.0.0.1/tcp/0",
            "/ip4/0.0.0.0/tcp/4001",
            "/ip4/127.0.0.1/udp/4001",
            "/ip4/127.0.0.1/tcp/4001/p2p-circuit",
        ] {
            assert!(
                split_pin(
                    invalid
                        .parse::<Multiaddr>()
                        .unwrap()
                        .with(Protocol::P2p(peer))
                )
                .is_err()
            );
        }
    }

    #[tokio::test]
    async fn timeout_backoff_public_and_revocation() {
        let peer = PeerId::random();
        let addr = "/ip4/127.0.0.1/tcp/4001"
            .parse::<Multiaddr>()
            .unwrap()
            .with(Protocol::P2p(peer));
        let mut cfg = Config {
            lighthouses: vec![addr],
            ..Default::default()
        };
        let key = Keypair::generate_ed25519();
        assert!(
            Node::new(
                key.clone(),
                Config {
                    lighthouses: cfg.lighthouses.clone(),
                    ..Default::default()
                }
            )
            .is_err()
        );
        cfg.members.insert(peer);
        let mut node = Node::new(key, cfg).unwrap();
        let now = Instant::now();
        let mgr = &mut node.relays;
        mgr.reconcile(&mut node.swarm, now);
        let first = mgr.slots[&peer].listener;
        let expired = now + RESERVE_TIMEOUT;
        mgr.reconcile(&mut node.swarm, expired);
        assert!(mgr.slots.is_empty());
        mgr.reconcile(&mut node.swarm, expired + RETRY);
        let retry = mgr.slots[&peer].listener;
        assert_ne!(first, retry);
        mgr.closed(first, expired + RETRY);
        mgr.listening(retry);
        mgr.reconcile(&mut node.swarm, expired + RETRY + RESERVE_TIMEOUT);
        assert_eq!(mgr.slots[&peer].listener, retry);
        mgr.public = true;
        mgr.reconcile(&mut node.swarm, expired + RETRY + RESERVE_TIMEOUT);
        assert!(mgr.slots.is_empty());
        mgr.public = false;
        node.revoke(peer);
        assert!(node.relays.slots.is_empty());
    }
}
