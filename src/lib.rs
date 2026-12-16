//! An experimental Fabric transport. The caller supplies the trusted roster.
pub mod astral;
mod auth;
mod authority;
mod autorelay;
pub mod circle;
pub mod control;
mod gate;
mod local_socket;
pub mod mesh;
pub mod operations;
mod overlay;
mod participation;
pub mod probe;
mod state;
pub mod vault;
mod wire;

use anyhow::{Result, ensure};
use futures::StreamExt;
use libp2p::{
    Multiaddr, PeerId, Swarm, SwarmBuilder, autonat, connection_limits, dcutr, identify,
    identity::Keypair,
    multiaddr::Protocol,
    noise, ping, relay,
    swarm::{ConnectionId, NetworkBehaviour, SwarmEvent},
    tcp, yamux,
};
use std::{
    collections::{HashMap, HashSet},
    time::Duration,
};
use tokio::time::{self, Instant, Interval, MissedTickBehavior};

use autorelay::AutoRelay;
use gate::{Gate, Policy, direct_ip};
type ProtocolHandler =
    libp2p::swarm::behaviour::toggle::Toggle<libp2p::request_response::Behaviour<wire::Frames>>;

/// Package builds advertise the installed version and source revision.
/// Version strings are diagnostic only and never authorize an update.
pub const VERSION: &str = match option_env!("FABRIC_BUILD") {
    Some(build) => build,
    None => env!("CARGO_PKG_VERSION"),
};

fn agent() -> String {
    format!("fabric-rs/{VERSION}")
}

const AUTH_GRACE: Duration = Duration::from_secs(30);

/// A dark node by default. Pins give addresses and designate NAT oracles.
/// They do not grant membership.
pub struct Config {
    pub members: HashSet<PeerId>,
    pub revoked: HashSet<PeerId>,
    pub listed: bool,
    pub serve_relay: bool,
    pub lighthouses: Vec<Multiaddr>,
    pub max_reservations: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            members: HashSet::new(),
            revoked: HashSet::new(),
            listed: false,
            serve_relay: false,
            lighthouses: vec![],
            max_reservations: 2,
        }
    }
}

#[derive(NetworkBehaviour)]
pub struct Behaviour {
    gate: Gate,
    limits: connection_limits::Behaviour,
    client: relay::client::Behaviour,
    identify: identify::Behaviour,
    ping: ping::Behaviour,
    nat: autonat::Behaviour,
    punch: dcutr::Behaviour,
    auth: ProtocolHandler,
    sync: ProtocolHandler,
    join: ProtocolHandler,
    queue: ProtocolHandler,
    streams: libp2p_stream::Behaviour,
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Transport,
    Probe,
    Mesh,
    Queue,
    Applicant,
}

pub type Event = SwarmEvent<BehaviourEvent>;

pub struct Node {
    swarm: Swarm<Behaviour>,
    relays: AutoRelay,
    grace: HashMap<ConnectionId, Instant>,
    maintenance: Interval,
}

impl Node {
    pub fn new(key: Keypair, config: Config) -> Result<Self> {
        Self::build(key, config, Mode::Transport)
    }

    fn build(key: Keypair, config: Config, mode: Mode) -> Result<Self> {
        let local = key.public().to_peer_id();
        let mut policy = Policy {
            members: config.members,
            revoked: config.revoked,
            listed: config.listed,
            ..Default::default()
        };
        let mut relays = AutoRelay::new(config.max_reservations);
        let mut nat_config = autonat::Config {
            use_connected: false,
            ..Default::default()
        };
        if !config.serve_relay {
            nat_config.throttle_clients_global_max = 0;
        }
        let mut nat = autonat::Behaviour::new(local, nat_config);
        for pin in config.lighthouses {
            let (peer, addr) = autorelay::split_pin(pin)?;
            ensure!(
                peer != local && policy.member(&peer),
                "lighthouse must be a different current member"
            );
            if policy.oracles.insert(peer) {
                nat.add_server(peer, Some(addr.clone()));
                relays.pins.push((peer, addr));
            }
        }
        let mut gate = Gate::new(local, policy, config.serve_relay);
        // Keep direct connection addresses through first-contact auth.
        // A cold pin becomes a NAT oracle only after proving membership.
        if matches!(mode, Mode::Mesh | Mode::Queue) {
            gate.authenticated = Some(HashSet::new());
        }
        // Minimal systems can boot before resolv.conf exists. Keep IP
        // transports usable without silently switching DNS providers.
        let (resolver, options) =
            hickory_resolver::system_conf::read_system_conf().unwrap_or_else(|error| {
                eprintln!(
                    "System resolver unavailable ({error}), using numeric peer addresses only"
                );
                (
                    libp2p::dns::ResolverConfig::from_name_servers(vec![]),
                    Default::default(),
                )
            });
        let swarm = SwarmBuilder::with_existing_identity(key)
            .with_tokio()
            .with_tcp(
                tcp::Config::default().nodelay(true),
                noise::Config::new,
                yamux::Config::default,
            )?
            .with_quic()
            .with_dns_config(resolver, options)
            .with_relay_client(noise::Config::new, yamux::Config::default)?
            .with_behaviour(|key, client| Behaviour {
                gate,
                limits: connection_limits::Behaviour::new(
                    connection_limits::ConnectionLimits::default()
                        .with_max_pending_incoming(Some(32))
                        .with_max_established(Some(128))
                        .with_max_established_per_peer(Some(4)),
                ),
                client,
                streams: libp2p_stream::Behaviour::new(),
                identify: identify::Behaviour::new(
                    identify::Config::new("/fabric-rs/0.1".into(), key.public())
                        .with_agent_version(agent())
                        .with_hide_listen_addrs(matches!(mode, Mode::Mesh | Mode::Queue)),
                ),
                ping: ping::Behaviour::default(),
                nat,
                punch: dcutr::Behaviour::new(local),
                auth: (!matches!(mode, Mode::Transport | Mode::Applicant))
                    .then(|| wire::protocol("/fabric/auth/2"))
                    .into(),
                join: match mode {
                    Mode::Queue => Some(wire::protocol("/fabric/join/1")),
                    Mode::Applicant => Some(wire::outbound("/fabric/join/1")),
                    _ => None,
                }
                .into(),
                queue: match mode {
                    Mode::Queue => Some(wire::protocol("/fabric/queue/1")),
                    Mode::Mesh => Some(wire::outbound("/fabric/queue/1")),
                    _ => None,
                }
                .into(),
                sync: matches!(mode, Mode::Mesh | Mode::Queue)
                    .then(|| wire::protocol("/fabric/sync/2"))
                    .into(),
            })?
            .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(60)))
            .build();
        let mut maintenance = time::interval(Duration::from_secs(1));
        maintenance.set_missed_tick_behavior(MissedTickBehavior::Skip);
        Ok(Self {
            swarm,
            relays,
            grace: HashMap::new(),
            maintenance,
        })
    }

    pub fn id(&self) -> PeerId {
        *self.swarm.local_peer_id()
    }

    pub fn listen(&mut self, addr: Multiaddr) -> Result<()> {
        self.listen_direct(addr).map(drop)
    }

    fn listen_direct(&mut self, addr: Multiaddr) -> Result<libp2p::core::transport::ListenerId> {
        ensure!(
            !addr
                .iter()
                .any(|p| matches!(p, Protocol::P2pCircuit | Protocol::P2p(_))),
            "expected a local transport address"
        );
        Ok(self.swarm.listen_on(addr)?)
    }

    /// Explicit confirmation is required before advertising a relay.
    pub fn announce(&mut self, addr: Multiaddr) -> Result<()> {
        ensure!(
            autorelay::is_direct(&addr),
            "expected a concrete TCP or QUIC address"
        );
        self.swarm.add_external_address(addr);
        Ok(())
    }

    pub fn dial(&mut self, addr: Multiaddr) -> Result<()> {
        ensure!(
            matches!(addr.iter().last(), Some(Protocol::P2p(_))),
            "dial address must end in /p2p/PEER_ID"
        );
        self.swarm.dial(addr)?;
        Ok(())
    }

    /// Withdraw relay rights before closing connections, including circuits.
    pub fn revoke(&mut self, peer: PeerId) {
        self.withdraw(peer);
        let _ = self.swarm.disconnect_peer_id(peer);
    }

    fn withdraw(&mut self, peer: PeerId) {
        self.swarm.behaviour_mut().gate.policy.revoked.insert(peer);
        self.swarm.behaviour_mut().nat.remove_server(&peer);
        self.relays.reconcile(&mut self.swarm, Instant::now());
    }

    /// Poll continuously to drive the transports, grace deadlines and retries.
    pub async fn next_event(&mut self) -> Event {
        loop {
            tokio::select! {
                _ = self.maintenance.tick() => {
                    let now = Instant::now();
                    self.grace.retain(|id, deadline| {
                        if now < *deadline { return true; }
                        self.swarm.close_connection(*id);
                        false
                    });
                    self.relays.reconcile(&mut self.swarm, now);
                }
                event = self.swarm.select_next_some() => {
                    self.observe(&event);
                    return event;
                }
            }
        }
    }

    fn observe(&mut self, event: &Event) {
        let gate = &self.swarm.behaviour().gate;
        match event {
            Event::ConnectionEstablished {
                peer_id,
                connection_id,
                ..
            } if !gate.policy.member(peer_id) => {
                self.grace
                    .insert(*connection_id, Instant::now() + AUTH_GRACE);
            }
            Event::ConnectionClosed {
                peer_id,
                connection_id,
                ..
            } => {
                self.grace.remove(connection_id);
                self.relays.observe(*connection_id, *peer_id, None);
            }
            Event::Behaviour(BehaviourEvent::Identify(identify::Event::Received {
                connection_id,
                peer_id,
                info,
            })) if self.swarm.behaviour().sync.as_ref().is_none() => {
                // Mesh waits for Fabric authentication on this connection.
                let hop = info.protocols.contains(&relay::HOP_PROTOCOL_NAME);
                // Only use direct addresses on the IP we actually authenticated.
                // An Identify response on a circuit cannot nominate another hop.
                let addr = if hop
                    && gate.policy.member(peer_id)
                    && let Some(ip) = gate.direct_member_ip(connection_id)
                {
                    info.listen_addrs
                        .iter()
                        .find(|a| autorelay::is_direct(a) && direct_ip(a) == Some(ip))
                        .cloned()
                } else {
                    None
                };
                self.relays.observe(*connection_id, *peer_id, addr);
            }
            Event::Behaviour(BehaviourEvent::Nat(autonat::Event::StatusChanged {
                new, ..
            })) => {
                self.relays.public = new.is_public();
            }
            Event::NewListenAddr { listener_id, .. } => self.relays.listening(*listener_id),
            Event::ListenerClosed { listener_id, .. } => {
                self.relays.closed(*listener_id, Instant::now())
            }
            _ => {}
        }
    }
}
