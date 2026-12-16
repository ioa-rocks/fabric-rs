//! Long-running mesh for one circle. Only a verified connection may
//! exchange a roster. All updates flow through this one event loop.
mod addresses;
mod advertise;
pub(crate) mod announce;
mod control;
mod exchange;
mod graph;
pub(crate) mod ledger;
mod native;
pub use native::up;
mod queue;
mod reachability;
mod routes;
mod status;
pub(crate) mod store;

use anyhow::{Context, Result, ensure};
use futures::StreamExt;
use libp2p::{
    Multiaddr, PeerId,
    core::transport::ListenerId,
    multiaddr::Protocol,
    request_response as rr,
    swarm::{ConnectionId, dial_opts::DialOpts},
};
use std::{
    collections::{HashMap, HashSet},
    path::Path,
    time::Duration,
};
use tokio::time::{self, Instant};

use crate::overlay::Overlay;
use crate::{BehaviourEvent, Config, Event, Mode, Node, auth, state::Target};
use routes::Link;
use store::Store;

struct Mesh {
    checks: reachability::Checks,
    graph: graph::Graph,
    astral: Option<crate::astral::Server>,
    vault: Option<crate::vault::Server>,
    pending: HashMap<rr::OutboundRequestId, (PeerId, crate::control::Reply)>,
    queue: queue::Queue,
    store: Store,
    overlay: Option<Overlay>,
    advertised: HashSet<Multiaddr>,
    announced: Vec<Multiaddr>,
    node: Node,
    pins: HashMap<PeerId, Vec<Multiaddr>>,
    links: HashMap<ConnectionId, Link>,
    listeners: HashSet<ListenerId>,
    circuit_dials: HashMap<ConnectionId, PeerId>,
    fallback: HashMap<PeerId, Instant>,
    relay_first: Option<(PeerId, Instant)>,
    retry: HashMap<PeerId, Instant>,
    changed: bool,
    epoch: usize,
}

#[derive(Default)]
pub struct Options {
    pub queue_admin: Option<PeerId>,
    pub queue: bool,
    pub listed: bool,
    pub relay: bool,
    pub announce: Vec<Multiaddr>,
    pub pin: Vec<Multiaddr>,
    pub relay_first: Option<PeerId>,
    pub no_tun: bool,
    pub no_dns: bool,
    pub no_vault: bool,
}

pub async fn run(input: &Path, dir: &Path) -> Result<()> {
    run_with_options(input, dir, Options::default()).await
}

pub async fn run_with_relay_first(
    input: &Path,
    dir: &Path,
    relay_first: Option<PeerId>,
) -> Result<()> {
    run_with_options(
        input,
        dir,
        Options {
            relay_first,
            ..Default::default()
        },
    )
    .await
}

pub async fn run_with_options(input: &Path, dir: &Path, options: Options) -> Result<()> {
    let _device = crate::state::lock_device(input)?;
    drive(input, dir, options, false, None).await
}

async fn drive(
    input: &Path,
    dir: &Path,
    mut options: Options,
    native: bool,
    link: Option<crate::overlay::Link>,
) -> Result<()> {
    let relay_first = options.relay_first;
    let (store, state) = Store::open(input, dir, native)?;
    let link = if native {
        link
    } else {
        crate::overlay::Link::configured(&state, None)?
    };
    let gate_trial = !native && options.queue_admin.is_some();
    if native {
        crate::circle::config::apply(&state, &mut options)?;
    } else if let Some(operator) = options.queue_admin {
        // Use the stopped gate's existing membership and endpoints. Do not
        // open application stores or write to the input directory.
        ensure!(state.queue_host, "input is not a queue host");
        ensure!(
            store.ledger.live(auth::now()?).contains_key(&operator),
            "trial operator is not a current member"
        );
        options.announce = announce::expand(
            state.announce_addrs.as_deref().unwrap_or_default(),
            &state.listen_addrs,
        )?;
    } else {
        ensure!(
            options.announce.iter().all(crate::autorelay::is_direct),
            "expected a concrete TCP or QUIC address"
        );
    }
    let mut pins: HashMap<PeerId, Vec<Multiaddr>> = HashMap::new();
    for text in state.bootstrap.into_iter().flatten() {
        let mut addr: Multiaddr = text.parse()?;
        if let Some(Protocol::P2p(peer)) = addr.pop() {
            pins.entry(peer).or_default().push(addr);
        }
    }
    for addr in options.pin {
        let (peer, direct) = crate::autorelay::split_pin(addr)?;
        ensure!(peer != store.local, "cannot pin the local node");
        pins.entry(peer).or_default().push(direct);
    }
    ensure!(
        !options.relay || !options.announce.is_empty(),
        "relay needs an announced address"
    );
    let queue = options.queue || options.queue_admin.is_some();
    let config = Config {
        listed: options.listed || queue,
        serve_relay: options.relay,
        max_reservations: if options.relay { 0 } else { 2 },
        ..Default::default()
    };
    ensure!(
        options.queue_admin != Some(store.local),
        "use --queue for local management"
    );
    let mode = if queue { Mode::Queue } else { Mode::Mesh };
    let mut node = Node::build(store.key.clone(), config, mode)?;
    for addr in &options.announce {
        if crate::autorelay::is_direct(addr) {
            node.announce(addr.clone())?;
        }
        println!("Announcing {addr}/p2p/{}", node.id());
    }
    ensure!(
        !state.listen_addrs.is_empty(),
        "no listen addresses configured"
    );
    let mut listeners = HashSet::new();
    for text in state.listen_addrs {
        listeners.insert(node.listen_direct(text.parse()?)?);
    }
    let overlay = if let Some(link) = link
        && !options.no_tun
        && state.tun != "off"
    {
        let members = store.ledger.live(auth::now()?);
        let control = node.swarm.behaviour().streams.new_control();
        Overlay::start(
            store.local,
            &members,
            control,
            !options.no_dns && state.dns != "off",
            link,
        )
        .await
        .unwrap_or_else(|e| {
            eprintln!("TUN unavailable, continuing without overlay: {e}");
            None
        })
    } else {
        None
    };
    let astral = (native && !state.participation.no_astral)
        .then(|| {
            crate::astral::Server::start(
                &dir.join("astral"),
                &store.ledger,
                store.key.clone(),
                node.swarm.behaviour().streams.new_control(),
            )
        })
        .transpose()?;
    let vault = (native && !options.no_vault)
        .then(|| {
            crate::vault::Server::start(
                &dir.join("vault"),
                state.participation.clone(),
                &store.ledger,
                store.local,
                node.swarm.behaviour().streams.new_control(),
            )
        })
        .transpose()?;
    let mut announcements = announce::updates(&options.announce);
    let mut mesh = Mesh {
        checks: reachability::Checks::new(
            node.swarm.behaviour().streams.new_control(),
            options.relay,
        )?,
        graph: graph::Graph::new(node.swarm.behaviour().streams.new_control())?,
        vault,
        astral,
        pending: HashMap::new(),
        queue: queue::Queue::new(options.queue_admin),
        overlay,
        advertised: options
            .announce
            .iter()
            .filter(|a| crate::autorelay::is_direct(a))
            .cloned()
            .collect(),
        announced: options.announce,
        epoch: store.ledger.keys.len(),
        store,
        node,
        pins,
        links: HashMap::new(),
        listeners,
        circuit_dials: HashMap::new(),
        fallback: HashMap::new(),
        relay_first: relay_first.map(|p| (p, Instant::now() + Duration::from_secs(6))),
        retry: HashMap::new(),
        changed: false,
    };
    mesh.reconcile(auth::now()?)?;
    if let Some(peer) = relay_first {
        ensure!(
            mesh.node.swarm.behaviour().gate.policy.member(&peer),
            "relay-first must name a current remote member"
        );
    }
    let mut server = (native || gate_trial)
        .then(|| crate::control::Server::bind(dir))
        .transpose()?;
    // Keep both registrations alive across network events. Recreating a
    // Ctrl-C future inside select can miss a signal between polls.
    use tokio::signal::unix::{SignalKind, signal};
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let mut tick = time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
    let mut next_sync = Instant::now() + Duration::from_secs(60);
    loop {
        tokio::select! {
            Some(next) = announcements.next() => {
                if next != mesh.announced {
                    mesh.announced = next;
                    mesh.publish(auth::now()?)?;
                }
            }
            event = mesh.checks.next() => mesh.check_event(event),
            event = mesh.graph.next() => mesh.graph_event(event, auth::now()?),
            call=crate::control::Server::next(&mut server)=>{
                let (request,reply)=call?;
                mesh.local_call(request,reply,auth::now()?)?;
            }
            _ = interrupt.recv() => return Ok(()),
            _ = terminate.recv() => return Ok(()),
            _ = tick.tick() => {
                let now = auth::now()?;
                let mut changed = mesh.store.refresh()?;
                if !changed && Instant::now() >= next_sync {
                    changed = mesh.store.ledger.prune(now);
                }
                mesh.commit(changed,now)?;
                mesh.publish(now)?;
                mesh.check_addresses();
                mesh.dial(now);
                if mesh.changed || Instant::now() >= next_sync {
                    let peers: HashSet<_> = mesh.links.values().filter(|l| l.verified).map(|l| l.peer).collect();
                    for peer in peers {
                        mesh.exchange(peer, now)?;
                    }
                    next_sync = Instant::now() + Duration::from_secs(60);
                    mesh.changed = false;
                }
            }
            event = mesh.node.next_event() => mesh.handle(event, auth::now()?)?,
        }
    }
}

impl Mesh {
    fn reconcile(&mut self, now: u64) -> Result<()> {
        let members = self.store.ledger.live(now);
        ensure!(
            members.contains_key(&self.store.local),
            "local admission revoked or expired"
        );
        let new: HashSet<_> = members
            .keys()
            .copied()
            .filter(|p| *p != self.store.local)
            .collect();
        let old = std::mem::replace(
            &mut self.node.swarm.behaviour_mut().gate.policy.members,
            new.clone(),
        );
        let epoch = self.store.ledger.keys.len();
        let rotated = epoch != self.epoch;
        self.epoch = epoch;
        for peer in old.difference(&new) {
            if self.links.values().any(|l| l.peer == *peer && l.verified) {
                self.node
                    .notify_withdrawal(*peer, &self.store.ledger, &self.links, rotated)?;
            } else {
                self.node.revoke(*peer);
            }
            self.links.retain(|_, l| l.peer != *peer);
            self.fallback.remove(peer);
            self.retry.remove(peer);
            println!("Withdrawn {peer}");
        }
        for peer in new.difference(&old) {
            self.node
                .swarm
                .behaviour_mut()
                .gate
                .policy
                .revoked
                .remove(peer);
            println!("Member {} {peer}", members[peer].name.escape_default());
        }
        let connected = || {
            self.links
                .values()
                .filter(|l| l.verified)
                .map(|l| l.peer)
                .collect()
        };
        if let Some(server) = &self.vault {
            server.connected(connected());
        }
        if let Some(server) = &self.astral {
            server.visitors.reconcile(
                &self.store.ledger,
                now,
                members[&self.store.local]
                    .chain
                    .leaf()
                    .terms
                    .permits("host"),
                |id, keep| {
                    if keep {
                        self.node.grace.remove(&id);
                    } else {
                        self.node.swarm.close_connection(id);
                    }
                },
            );
            server.connected(connected());
        }
        if let Some(overlay) = &self.overlay
            && !overlay.update(self.store.local, &members, connected())
        {
            eprintln!(
                "Local overlay assignment changed, stopping {} until restart",
                overlay.link.name
            );
            self.overlay = None;
        }
        if old != new {
            self.refresh_relays();
        }
        Ok(())
    }

    fn commit(&mut self, dirty: bool, now: u64) -> Result<()> {
        if dirty {
            self.store.ledger.prune(now);
            self.store.save()?;
            if let Some(server) = &self.vault {
                server.refresh(&self.store.ledger);
            }
            if let Some(server) = &self.astral {
                server.refresh(&self.store.ledger);
            }
            self.changed = true;
        }
        self.reconcile(now)
    }

    fn handle(&mut self, event: Event, now: u64) -> Result<()> {
        match event {
            Event::NewListenAddr {
                address,
                listener_id,
            } => {
                if self.listeners.contains(&listener_id) {
                    println!("Listening {address}/p2p/{}", self.store.local);
                } else {
                    println!("Reserved {address}");
                }
            }
            Event::ListenerClosed {
                listener_id,
                reason,
                ..
            } => {
                if self.listeners.remove(&listener_id) {
                    reason.context("mesh listener closed")?;
                    ensure!(!self.listeners.is_empty(), "all direct listeners closed");
                } else {
                    if let Err(e) = reason {
                        eprintln!("Relay listener closed: {e}");
                    }
                    self.publish(now)?;
                }
            }
            Event::ConnectionEstablished {
                peer_id,
                connection_id,
                endpoint,
                num_established,
                ..
            } => {
                self.circuit_dials.remove(&connection_id);
                self.reconcile(now)?;
                if !endpoint.is_relayed()
                    && self
                        .relay_first
                        .is_some_and(|(p, until)| p == peer_id && Instant::now() < until)
                {
                    // The remote can dial back before a reservation is usable.
                    println!("Deferring direct connection from {peer_id} for relay trial");
                    self.node.swarm.close_connection(connection_id);
                    return Ok(());
                }
                // AutoNAT v2 dialers can use a temporary PeerId. Allow
                // only the callback during the existing transport grace.
                let policy = &self.node.swarm.behaviour().gate.policy;
                if num_established.get() == 1
                    && !policy.member(&peer_id)
                    && self.checks.client.matches(&endpoint)
                {
                    self.checks.incoming.insert(peer_id, connection_id);
                    if !policy.listed {
                        return Ok(());
                    }
                }
                // An applicant may still be polling after the original
                // connection timed out. Let it collect the certificate
                // before expecting the Fabric handshake.
                if endpoint.is_listener() && self.queue.awaiting_collection(peer_id, now) {
                    self.links
                        .insert(connection_id, Link::new(peer_id, &endpoint));
                    self.node
                        .grace
                        .insert(connection_id, Instant::now() + crate::AUTH_GRACE);
                    return Ok(());
                }
                // A bootstrap pin permits only an outgoing introduction.
                // Require proof before any roster exchange or relay use.
                let cold = endpoint.is_dialer()
                    && self.pins.contains_key(&peer_id)
                    && !self.store.ledger.known(peer_id);
                if cold || self.node.swarm.behaviour().gate.policy.member(&peer_id) {
                    self.links
                        .insert(connection_id, Link::new(peer_id, &endpoint));
                    self.fallback.remove(&peer_id);
                    let hello = self.store.ledger.hello(self.store.local, now)?;
                    // request_response distributes consecutive requests round-robin.
                    // Cover the new connection even during a direct upgrade.
                    let auth = self.node.swarm.behaviour_mut().auth.as_mut().unwrap();
                    for _ in 0..num_established.get() {
                        auth.send_request(&peer_id, hello.clone());
                    }
                } else if self.node.swarm.behaviour().gate.policy.listed && endpoint.is_listener() {
                    // Unknown callers speak first. They have only the
                    // transport grace window until a signed proof arrives.
                    if let Some(server) = &self.astral
                        && !server.visitors.open(peer_id, connection_id)
                    {
                        self.node.swarm.close_connection(connection_id);
                        return Ok(());
                    }
                    self.links
                        .insert(connection_id, Link::new(peer_id, &endpoint));
                } else {
                    self.node.swarm.close_connection(connection_id);
                }
            }
            Event::OutgoingConnectionError { connection_id, .. } => {
                self.circuit_dials.remove(&connection_id);
            }
            Event::ConnectionClosed {
                connection_id,
                peer_id,
                num_established,
                ..
            } => {
                if self.checks.incoming.get(&peer_id) == Some(&connection_id) {
                    self.checks.incoming.remove(&peer_id);
                }
                if let Some(server) = &self.astral {
                    server.visitors.close(peer_id, connection_id);
                }
                // A rejected inbound attempt must not reset outbound backoff.
                if self
                    .links
                    .remove(&connection_id)
                    .is_some_and(|l| l.verified)
                    && num_established == 0
                {
                    self.retry.remove(&peer_id);
                }
                self.reconcile(now)?;
                self.refresh_relays();
            }
            Event::Behaviour(BehaviourEvent::Identify(libp2p::identify::Event::Received {
                connection_id,
                info,
                ..
            })) => {
                self.identify(connection_id, info);
            }
            Event::Behaviour(BehaviourEvent::Gate(event)) => println!("Relay {event:?}"),
            Event::Behaviour(BehaviourEvent::Punch(event)) => match event.result {
                Ok(id) => {
                    if let Some(link) = self.links.get_mut(&id) {
                        link.punched = true;
                        println!("DCUtR connected to {} over {}", link.peer, link.transport);
                    }
                }
                Err(e) => eprintln!("DCUtR with {} failed: {e}", event.remote_peer_id),
            },
            Event::Behaviour(BehaviourEvent::Client(
                libp2p::relay::client::Event::ReservationReqAccepted {
                    relay_peer_id,
                    renewal: true,
                    ..
                },
            )) => println!("Renewed reservation on {relay_peer_id}"),
            Event::Behaviour(BehaviourEvent::Ping(ping)) => {
                if let Some(link) = self.links.get_mut(&ping.connection)
                    && let Ok(rtt) = ping.result
                    && link.rtt.replace(rtt).is_none()
                {
                    println!("Ping {} via {} {rtt:?}", link.peer, link.path());
                }
            }
            Event::Behaviour(BehaviourEvent::Join(rr::Event::Message {
                peer,
                connection_id,
                message,
            })) => {
                self.join_request(peer, connection_id, message, now);
            }
            Event::Behaviour(BehaviourEvent::Queue(event)) => self.queue_event(event, now)?,
            Event::Behaviour(BehaviourEvent::Auth(rr::Event::Message {
                peer,
                connection_id,
                message,
            })) => {
                if self.links.contains_key(&connection_id) {
                    self.handshake(peer, connection_id, message, now)?;
                }
            }
            Event::Behaviour(BehaviourEvent::Auth(rr::Event::OutboundFailure {
                connection_id,
                ..
            })) => {
                if self.links.get(&connection_id).is_some_and(|l| !l.verified) {
                    self.node.swarm.close_connection(connection_id);
                }
            }
            Event::Behaviour(BehaviourEvent::Sync(rr::Event::Message {
                peer,
                connection_id,
                message,
            })) => {
                self.receive_sync(peer, connection_id, message, now)?;
            }
            _ => {}
        }
        Ok(())
    }
}
