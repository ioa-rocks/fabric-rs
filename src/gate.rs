//! Transport admission and the circuit-v2 server share one membership view.
use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    task::{Context, Poll, ready},
    time::Duration,
};

use libp2p::{
    Multiaddr, PeerId,
    core::{Endpoint, transport::PortUse},
    multiaddr::Protocol,
    relay,
    swarm::{
        ConnectionDenied, ConnectionId, FromSwarm, NetworkBehaviour, NotifyHandler, THandler,
        THandlerInEvent, THandlerOutEvent, ToSwarm, behaviour::toggle::Toggle,
    },
};

#[derive(Default)]
pub(crate) struct Policy {
    pub members: HashSet<PeerId>,
    pub revoked: HashSet<PeerId>,
    pub listed: bool,
    pub oracles: HashSet<PeerId>,
}

impl Policy {
    pub fn member(&self, peer: &PeerId) -> bool {
        self.members.contains(peer) && !self.revoked.contains(peer)
    }
}

pub(crate) fn direct_ip(addr: &Multiaddr) -> Option<IpAddr> {
    if addr.iter().any(|p| p == Protocol::P2pCircuit) {
        return None;
    }
    match addr.iter().next()? {
        Protocol::Ip4(ip) => Some(ip.into()),
        Protocol::Ip6(ip) => Some(ip.into()),
        _ => None,
    }
}

type Server = Toggle<relay::Behaviour>;

// A circuit can be the only path for TUN and Vault. rust-libp2p
// advertises explicit limits, so use the largest wire values to match
// Go's WithInfiniteLimits while retaining rate and concurrency caps.
fn relay_config() -> relay::Config {
    relay::Config {
        max_circuit_duration: Duration::from_secs(u32::MAX.into()),
        max_circuit_bytes: u64::MAX,
        ..Default::default()
    }
}

pub struct Gate {
    pub(crate) policy: Policy,
    pub(crate) refused_inbound: u64,
    server: Server,
    // A listed mesh can learn a member on an existing connection.
    // Its HOP handler must wait for Fabric proof on that exact connection.
    pub(crate) authenticated: Option<HashSet<ConnectionId>>,
    connections: HashMap<ConnectionId, (PeerId, Option<IpAddr>)>,
}

impl Gate {
    pub(crate) fn new(local: PeerId, policy: Policy, serve: bool) -> Self {
        Self {
            policy,
            refused_inbound: 0,
            server: serve
                .then(|| relay::Behaviour::new(local, relay_config()))
                .into(),
            authenticated: None,
            connections: HashMap::new(),
        }
    }

    pub(crate) fn serves_relay(&self) -> bool {
        self.server.as_ref().is_some()
    }

    fn check_outbound(&self, peer: PeerId) -> Result<(), ConnectionDenied> {
        if self.policy.revoked.contains(&peer) {
            return Err(ConnectionDenied::new("revoked peer"));
        }
        Ok(())
    }

    pub(crate) fn direct_member_ip(&self, id: &ConnectionId) -> Option<IpAddr> {
        self.connections.get(id).and_then(|(_, ip)| *ip)
    }

    fn oracle_dialback(&self, remote: &Multiaddr) -> bool {
        let Some(ip) = direct_ip(remote) else {
            return false;
        };
        self.connections.iter().any(|(id, (peer, addr))| {
            *addr == Some(ip) && self.policy.oracles.contains(peer) && self.authorized(id)
        })
    }

    fn authorized(&self, id: &ConnectionId) -> bool {
        self.authenticated
            .as_ref()
            .is_none_or(|verified| verified.contains(id))
            && self
                .connections
                .get(id)
                .is_some_and(|(target, _)| self.policy.member(target))
    }

    fn may_notify(&self, peer: &PeerId, handler: &NotifyHandler) -> bool {
        // On a circuit request libp2p-relay uses the source PeerId and the
        // destination ConnectionId. Check both even while disconnects drain.
        let NotifyHandler::One(id) = handler else {
            return false;
        };
        self.policy.member(peer) && self.authorized(id)
    }
}

impl NetworkBehaviour for Gate {
    type ConnectionHandler = THandler<Server>;
    type ToSwarm = relay::Event;

    fn handle_pending_outbound_connection(
        &mut self,
        _: ConnectionId,
        peer: Option<PeerId>,
        _: &[Multiaddr],
        _: Endpoint,
    ) -> Result<Vec<Multiaddr>, ConnectionDenied> {
        if let Some(peer) = peer {
            self.check_outbound(peer)?;
        }
        Ok(vec![])
    }

    fn handle_established_inbound_connection(
        &mut self,
        id: ConnectionId,
        peer: PeerId,
        local: &Multiaddr,
        remote: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        if self.policy.member(&peer) {
            return self
                .server
                .handle_established_inbound_connection(id, peer, local, remote);
        }
        if self.policy.revoked.contains(&peer)
            || !(self.policy.listed || self.oracle_dialback(remote))
        {
            self.refused_inbound = self.refused_inbound.saturating_add(1);
            return Err(ConnectionDenied::new("inbound peer denied"));
        }
        if self.authenticated.is_some() {
            return self
                .server
                .handle_established_inbound_connection(id, peer, local, remote);
        }
        // Static transports have no way to promote this connection.
        Server::from(None).handle_established_inbound_connection(id, peer, local, remote)
    }

    fn handle_established_outbound_connection(
        &mut self,
        id: ConnectionId,
        peer: PeerId,
        addr: &Multiaddr,
        role: Endpoint,
        port: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        self.check_outbound(peer)?;
        if self.policy.member(&peer) || self.authenticated.is_some() {
            return self
                .server
                .handle_established_outbound_connection(id, peer, addr, role, port);
        }
        Server::from(None).handle_established_outbound_connection(id, peer, addr, role, port)
    }

    fn on_swarm_event(&mut self, event: FromSwarm) {
        match event {
            FromSwarm::ConnectionEstablished(e) => {
                if !self.policy.member(&e.peer_id) && self.authenticated.is_none() {
                    return;
                }
                let ip = direct_ip(e.endpoint.get_remote_address());
                self.connections.insert(e.connection_id, (e.peer_id, ip));
            }
            FromSwarm::ConnectionClosed(e) => {
                if let Some(ids) = &mut self.authenticated {
                    ids.remove(&e.connection_id);
                }
                if self.connections.remove(&e.connection_id).is_none() {
                    return;
                }
            }
            FromSwarm::AddressChange(e) => {
                if let Some((_, ip)) = self.connections.get_mut(&e.connection_id) {
                    *ip = direct_ip(e.new.get_remote_address());
                }
            }
            _ => {}
        }
        self.server.on_swarm_event(event);
    }

    fn on_connection_handler_event(
        &mut self,
        peer: PeerId,
        id: ConnectionId,
        event: THandlerOutEvent<Self>,
    ) {
        if self.policy.member(&peer) && self.authorized(&id) {
            self.server.on_connection_handler_event(peer, id, event);
        }
    }

    fn poll(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        loop {
            let action = ready!(self.server.poll(cx));
            if let ToSwarm::NotifyHandler {
                peer_id, handler, ..
            } = &action
                && !self.may_notify(peer_id, handler)
            {
                continue;
            }
            return Poll::Ready(action);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_endpoints_must_remain_members_while_a_circuit_is_queued() {
        let src = PeerId::random();
        let dst = PeerId::random();
        let conn = ConnectionId::new_unchecked(42);
        let mut gate = Gate::new(
            PeerId::random(),
            Policy {
                members: [src, dst].into(),
                ..Default::default()
            },
            true,
        );
        gate.connections.insert(conn, (dst, None));
        let handler = NotifyHandler::One(conn);
        assert!(gate.may_notify(&src, &handler));
        for peer in [src, dst] {
            gate.policy.revoked.insert(peer);
            assert!(!gate.may_notify(&src, &handler));
            gate.policy.revoked.clear();
        }
        gate.connections.clear();
        assert!(!gate.may_notify(&src, &handler));
    }

    #[test]
    fn dialback_requires_a_live_direct_pinned_member_and_never_overrides_revocation() {
        let oracle = PeerId::random();
        let remote = PeerId::random();
        let addr = "/ip4/192.0.2.1/tcp/12".parse().unwrap();
        let id = ConnectionId::new_unchecked(1);
        let mut gate = Gate::new(PeerId::random(), Policy::default(), false);
        gate.connections.insert(id, (oracle, direct_ip(&addr)));
        gate.policy.members.insert(oracle);
        assert!(!gate.oracle_dialback(&addr));
        gate.policy.oracles.insert(oracle);
        assert!(gate.oracle_dialback(&addr));
        assert!(!gate.oracle_dialback(&"/ip4/192.0.2.2/tcp/12".parse().unwrap()));
        assert!(!gate.oracle_dialback(&addr.clone().with(Protocol::P2pCircuit)));
        gate.policy.revoked.insert(remote);
        assert!(
            gate.handle_established_inbound_connection(id, remote, &addr, &addr)
                .is_err()
        );
        gate.policy.revoked.insert(oracle);
        assert!(!gate.oracle_dialback(&addr));
        gate.policy.revoked.clear();
        gate.connections.clear();
        assert!(!gate.oracle_dialback(&addr));
    }
}
