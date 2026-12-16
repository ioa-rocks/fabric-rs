//! Bounded, read-only peer trial against a stopped Go node's state.
use crate::auth;

use crate::state::{State, Target, lock_device};
use anyhow::{Context, Result, ensure};
use libp2p::{
    Multiaddr, PeerId,
    core::{PeerRecord, SignedEnvelope},
    identity::Keypair,
    multiaddr::Protocol,
    request_response::{self as rr, Message},
    swarm::{ConnectionId, dial_opts::DialOpts},
};
use serde_bytes::ByteBuf;
use std::{
    collections::{HashMap, HashSet},
    fs,
    path::Path,
    time::Duration,
};

use super::{BehaviourEvent, Config, Event, Node};
struct Trial {
    key: Keypair,
    root: String,
    hello: Vec<u8>,
    listeners: Vec<Multiaddr>,
    targets: HashMap<PeerId, Target>,
}

impl Trial {
    fn load(dir: &Path, seconds: u64) -> Result<Self> {
        let (config, circle) = State::open(dir)?;
        let root = config.namespace_did;
        for file in ["revocations.cbor", "handovers.cbor"] {
            let path = circle.join(file);
            if path.try_exists()? {
                let list: Option<Vec<ByteBuf>> = auth::decode(&fs::read(path)?)?;
                ensure!(
                    list.is_none_or(|v| v.is_empty()),
                    "probe cannot evaluate {file}"
                );
            }
        }
        let key = Keypair::from_protobuf_encoding(&fs::read(dir.join("device.key"))?)?;
        let local = key.public().to_peer_id();
        let cert = fs::read(dir.join("cert.cbor"))?;
        let now = auth::now()?;
        let own = auth::verify(&cert, &root, now).context("local admission")?;
        ensure!(
            own.peer == local && own.expires > now + seconds,
            "device key mismatch or expiring admission"
        );
        let hello = auth::present(cert)?;
        let mut targets = HashMap::new();
        let devices: Vec<ByteBuf> = auth::decode(&fs::read(circle.join("devices.cbor"))?)?;
        for item in devices {
            let member = auth::verify(&item, &root, now).context("roster admission")?;
            if member.peer != local && member.expires > now + seconds {
                targets.insert(
                    member.peer,
                    Target {
                        name: member.name.escape_default().to_string(),
                        addrs: vec![],
                    },
                );
            }
        }
        for addr in config.bootstrap.into_iter().flatten() {
            let addr: Multiaddr = addr.parse()?;
            if let Some(Protocol::P2p(peer)) = addr.iter().last()
                && let Some(target) = targets.get_mut(&peer)
            {
                target.add(addr, peer);
            }
        }
        let cache = dir.join("records.cbor");
        if cache.try_exists()? {
            let records: Vec<ByteBuf> = auth::decode(&fs::read(cache)?)?;
            for raw in records {
                let record = PeerRecord::from_signed_envelope_interop(
                    SignedEnvelope::from_protobuf_encoding(&raw)?,
                )?;
                if let Some(target) = targets.get_mut(&record.peer_id()) {
                    for addr in record.addresses() {
                        target.add(addr.clone(), record.peer_id());
                    }
                }
            }
        }
        let listeners = config
            .listen_addrs
            .iter()
            .map(|s| s.parse())
            .collect::<Result<_, _>>()?;
        Ok(Self {
            key,
            root,
            hello,
            listeners,
            targets,
        })
    }
}

struct Link {
    peer: PeerId,
    ping: bool,
    auth: bool,
}

pub async fn run(dir: &Path, check: bool, seconds: u64) -> Result<()> {
    ensure!(
        (1..=60).contains(&seconds),
        "trial duration must be 1–60 seconds"
    );
    let trial = Trial::load(dir, seconds)?;
    println!("Signed roster, {} remote members", trial.targets.len());
    for target in trial.targets.values() {
        println!("  {}  {} direct addresses", target.name, target.addrs.len());
    }
    ensure!(
        trial.targets.values().any(|t| !t.addrs.is_empty()),
        "no dialable members"
    );
    if check {
        return Ok(());
    }
    let _device = lock_device(dir)?;
    let mut node = Node::build(
        trial.key,
        Config {
            members: trial.targets.keys().copied().collect(),
            max_reservations: 0,
            ..Default::default()
        },
        crate::Mode::Probe,
    )?;
    for addr in trial.listeners {
        node.listen(addr)?;
    }
    for (id, target) in &trial.targets {
        if !target.addrs.is_empty() {
            let opts = DialOpts::peer_id(*id)
                .addresses(target.addrs.clone())
                .build();
            node.swarm.dial(opts)?;
        }
    }
    let mut links: HashMap<ConnectionId, Link> = HashMap::new();
    let mut verified = HashSet::new();
    let deadline = tokio::time::sleep(Duration::from_secs(seconds));
    tokio::pin!(deadline);
    loop {
        let event = tokio::select! {
            _ = &mut deadline => break,
            e = node.next_event() => e,
        };
        match event {
            Event::ConnectionEstablished {
                peer_id,
                connection_id,
                endpoint,
                ..
            } => {
                let Some(target) = trial.targets.get(&peer_id) else {
                    continue;
                };
                let transport = if endpoint
                    .get_remote_address()
                    .iter()
                    .any(|p| p == Protocol::QuicV1)
                {
                    "QUIC"
                } else {
                    "TCP"
                };
                println!("Connected {} over {transport}", target.name);
                links.insert(
                    connection_id,
                    Link {
                        peer: peer_id,
                        ping: false,
                        auth: false,
                    },
                );
                node.swarm
                    .behaviour_mut()
                    .auth
                    .as_mut()
                    .unwrap()
                    .send_request(&peer_id, trial.hello.clone());
            }
            Event::ConnectionClosed { connection_id, .. } => {
                links.remove(&connection_id);
            }
            Event::Behaviour(BehaviourEvent::Auth(rr::Event::Message {
                peer,
                connection_id,
                message,
            })) => {
                let Some(link) = links.get_mut(&connection_id) else {
                    continue;
                };
                match message {
                    Message::Request {
                        request, channel, ..
                    } => {
                        auth::check(&request, &trial.root, peer)?;
                        ensure!(
                            node.swarm
                                .behaviour_mut()
                                .auth
                                .as_mut()
                                .unwrap()
                                .send_response(channel, trial.hello.clone())
                                .is_ok(),
                            "auth stream closed"
                        );
                    }
                    Message::Response { response, .. } => {
                        auth::check(&response, &trial.root, peer)?;
                        link.auth = true;
                    }
                }
            }
            Event::Behaviour(BehaviourEvent::Auth(rr::Event::OutboundFailure {
                peer,
                error,
                ..
            })) => {
                eprintln!(
                    "Handshake failed for {}: {error}",
                    trial.targets[&peer].name
                );
            }
            Event::Behaviour(BehaviourEvent::Ping(ping)) if ping.result.is_ok() => {
                if let Some(link) = links.get_mut(&ping.connection) {
                    link.ping = true;
                }
            }
            Event::ListenerClosed {
                reason: Err(error), ..
            } => return Err(error.into()),
            _ => continue,
        }
        for link in links.values() {
            if link.ping && link.auth && verified.insert(link.peer) {
                println!(
                    "Verified {} (auth/2 + ping)",
                    trial.targets[&link.peer].name
                );
            }
        }
    }
    println!(
        "Verified {} of {} remote members",
        verified.len(),
        trial.targets.len()
    );
    ensure!(!verified.is_empty(), "no peers verified");
    Ok(())
}
