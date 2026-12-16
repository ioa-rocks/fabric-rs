//! Mesh routes are derived from live authenticated links. A destination's
//! record names a hop but cannot supply a dial address for that hop.
use super::*;
use crate::{autorelay::is_direct, gate::direct_ip};
use libp2p::{identify, relay, swarm::dial_opts::PeerCondition};

pub(super) struct Link {
    pub peer: PeerId,
    pub relayed: bool,
    pub verified: bool,
    pub punched: bool,
    pub rtt: Option<Duration>,
    pub transport: &'static str,
    pub synced: bool,
    pub agent: Option<String>,
    pub observed: Option<std::net::IpAddr>,
    hop: Option<Multiaddr>,
}

impl Link {
    pub fn new(peer: PeerId, endpoint: &libp2p::core::ConnectedPoint) -> Self {
        let transport = endpoint
            .get_remote_address()
            .iter()
            .find_map(|p| match p {
                Protocol::Tcp(_) => Some("tcp"),
                Protocol::QuicV1 => Some("quic"),
                _ => None,
            })
            .unwrap_or("");
        Self {
            peer,
            relayed: endpoint.is_relayed(),
            verified: false,
            punched: false,
            rtt: None,
            transport,
            synced: false,
            agent: None,
            observed: None,
            hop: None,
        }
    }

    pub fn millis(&self) -> Option<f64> {
        self.rtt.map(|rtt| rtt.as_secs_f64() * 1000.0)
    }

    pub fn path(&self) -> &'static str {
        if self.relayed { "relay" } else { "direct" }
    }
}

// Go records normally omit the destination. Rust listeners include it.
fn circuit(mut addr: Multiaddr, destination: PeerId) -> Option<(PeerId, Multiaddr)> {
    if let Some(Protocol::P2p(id)) = addr.iter().last() {
        if id != destination {
            return None;
        }
        addr.pop();
    }
    let route = addr.clone();
    let Protocol::P2pCircuit = addr.pop()? else {
        return None;
    };
    let Protocol::P2p(hop) = addr.pop()? else {
        return None;
    };
    if hop == destination
        || addr.is_empty()
        || addr
            .iter()
            .any(|p| matches!(p, Protocol::P2p(_) | Protocol::P2pCircuit))
    {
        return None;
    }
    Some((hop, route))
}

impl Mesh {
    pub(super) fn identify(&mut self, id: ConnectionId, info: identify::Info) {
        let Some(link) = self.links.get_mut(&id) else {
            return;
        };
        // Peer-supplied display metadata, never used for authorization.
        link.agent = Some(
            info.agent_version
                .chars()
                .filter(|c| !c.is_control())
                .take(128)
                .collect(),
        );
        if link.relayed {
            return;
        }
        link.observed = reachability::observed(&info);
        let ip = self.node.swarm.behaviour().gate.direct_member_ip(&id);
        link.hop = if info.protocols.contains(&relay::HOP_PROTOCOL_NAME) {
            info.listen_addrs
                .into_iter()
                .find(|a| is_direct(a) && direct_ip(a) == ip)
                .or_else(|| self.pins.get(&link.peer)?.first().cloned())
        } else {
            None
        };
        self.refresh_relays();
    }

    pub(super) fn refresh_relays(&mut self) {
        let behaviour = self.node.swarm.behaviour_mut();
        let mut hops = Vec::new();
        let mut oracles = HashSet::new();
        for link in self.links.values() {
            if !link.verified || link.relayed || !behaviour.gate.policy.member(&link.peer) {
                continue;
            }
            if self.pins.contains_key(&link.peer) {
                oracles.insert(link.peer);
            }
            if let Some(addr) = &link.hop {
                hops.push((link.peer, addr.clone()));
            }
        }
        for peer in behaviour.gate.policy.oracles.difference(&oracles) {
            behaviour.nat.remove_server(peer);
        }
        for peer in oracles.difference(&behaviour.gate.policy.oracles) {
            behaviour.nat.add_server(*peer, None);
        }
        behaviour.gate.policy.oracles = oracles;
        hops.sort_by_key(|(p, _)| (!self.pins.contains_key(p), *p));
        hops.dedup_by_key(|(p, _)| *p);
        self.node.relays.pins = hops;
        self.node
            .relays
            .reconcile(&mut self.node.swarm, Instant::now());
    }

    fn routes(&self, peer: PeerId, now: u64) -> (Vec<Multiaddr>, Vec<Multiaddr>) {
        let mut direct = Target {
            name: String::new(),
            addrs: vec![],
        };
        let mut routes = Vec::new();
        for addr in self.pins.get(&peer).into_iter().flatten() {
            direct.add(addr.clone(), peer);
        }
        if let Some(record) = self.store.book.get(&peer, now) {
            for addr in record.addresses() {
                direct.add(addr.clone(), peer);
                if let Some((hop, _)) = circuit(addr.clone(), peer)
                    && let Some((_, gateway)) =
                        self.node.relays.pins.iter().find(|(p, _)| *p == hop)
                {
                    let route = gateway
                        .clone()
                        .with(Protocol::P2p(hop))
                        .with(Protocol::P2pCircuit);
                    if !routes.contains(&route) {
                        routes.push(route);
                    }
                }
            }
        }
        if let Some(overlay) = &self.overlay {
            let net = overlay.network();
            direct.addrs.retain(|addr|!matches!(direct_ip(addr), Some(std::net::IpAddr::V4(ip)) if net.contains(&ip)));
        }
        (direct.addrs, routes)
    }

    pub(super) fn dial(&mut self, now: u64) {
        let mut peers = self.node.swarm.behaviour().gate.policy.members.clone();
        peers.extend(
            self.pins
                .keys()
                .copied()
                .filter(|peer| !self.store.ledger.known(*peer)),
        );
        let at = Instant::now();
        if let Some((peer, until)) = self.relay_first
            && at >= until
        {
            self.relay_first = None;
            self.retry.remove(&peer);
        }
        for peer in peers {
            let connected = self.node.swarm.is_connected(&peer);
            if connected {
                self.fallback.remove(&peer);
                if self.links.values().any(|l| l.peer == peer && !l.relayed) {
                    continue;
                }
            }
            // Give direct addresses a head start. A black-holed address
            // must not delay a usable relay until transport timeout.
            let fallback = self.fallback.get(&peer).is_some_and(|t| *t <= at);
            if !fallback && self.retry.get(&peer).is_some_and(|t| *t > at) {
                continue;
            }
            let (mut direct, circuits) = self.routes(peer, now);
            if self.relay_first.is_some_and(|(id, _)| id == peer) {
                if connected {
                    continue;
                }
                direct.clear();
            }
            let via_relay = !connected && (fallback || direct.is_empty());
            let (addresses, condition) = if via_relay {
                self.fallback.remove(&peer);
                // A relay can race a slow direct dial, never another relay
                // dial to the same peer, even after a fresh record arrives.
                if self.circuit_dials.values().any(|p| *p == peer) {
                    continue;
                }
                (circuits, PeerCondition::Always)
            } else {
                if !connected {
                    self.fallback.insert(peer, at + Duration::from_secs(2));
                }
                (direct, PeerCondition::NotDialing)
            };
            if addresses.is_empty() {
                continue;
            }
            if via_relay {
                println!("Dialing {peer} via relay");
            }
            // A newly enrolled peer can arrive before its bootstrap has
            // reloaded the owner's roster. Retry that first dial promptly,
            // then use the normal backoff for an unavailable bootstrap.
            let delay = if connected {
                120
            } else if self.pins.contains_key(&peer) && !self.retry.contains_key(&peer) {
                3
            } else {
                15
            };
            self.retry.insert(peer, at + Duration::from_secs(delay));
            let opts = DialOpts::peer_id(peer)
                .condition(condition)
                .addresses(addresses)
                .build();
            let id = opts.connection_id();
            if let Err(error) = self.node.swarm.dial(opts) {
                eprintln!("Dial {peer}: {error}");
            } else if via_relay {
                self.circuit_dials.insert(id, peer);
            }
        }
    }

    pub(super) fn publish(&mut self, now: u64) -> Result<()> {
        let mut addrs: Vec<_> = self
            .node
            .swarm
            .listeners()
            .filter_map(|addr| {
                if addr.iter().any(|p| p == Protocol::P2pCircuit) {
                    let (hop, route) = circuit(addr.clone(), self.store.local)?;
                    return self.node.relays.reserved(&hop).then_some(route);
                }
                Some(addr.clone())
            })
            .collect();
        addrs.extend(self.announced.iter().cloned());
        advertise::filter(&mut addrs, self.overlay.as_ref().map(Overlay::network));
        addrs.sort();
        addrs.dedup();
        // Identify should see the same direct addresses as the signed record.
        // The relay client manages confirmed circuit addresses separately.
        let direct: HashSet<_> = addrs.iter().filter(|a| is_direct(a)).cloned().collect();
        for addr in self.advertised.difference(&direct) {
            self.node.swarm.remove_external_address(addr);
        }
        for addr in direct.difference(&self.advertised) {
            self.node.swarm.add_external_address(addr.clone());
        }
        self.advertised = direct;
        if !addrs.is_empty() && self.store.book.publish(&self.store.key, addrs, now)? {
            self.commit(true, now)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn circuit_requires_one_hop_and_matching_destination() {
        let dest = PeerId::random();
        let hop = PeerId::random();
        let base = format!("/dns4/relay.test/tcp/4001/p2p/{hop}/p2p-circuit");
        for suffix in [String::new(), format!("/p2p/{dest}")] {
            let (id, addr) = circuit(format!("{base}{suffix}").parse().unwrap(), dest).unwrap();
            assert_eq!(id, hop);
            assert_eq!(addr.to_string(), base);
        }
        for invalid in [
            format!("{base}/p2p/{hop}"),
            format!("{base}/p2p/{hop}/p2p-circuit"),
            format!("/ip4/127.0.0.1/tcp/10/p2p/{dest}/p2p-circuit"),
        ] {
            assert!(circuit(invalid.parse().unwrap(), dest).is_none());
        }
    }
}
