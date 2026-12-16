//! A private node reserves a slot. The caller knows only the circuit route.
use std::time::Duration;

use anyhow::{Result, ensure};
use fabric_rs::{BehaviourEvent, Config, Event, Node};
use libp2p::{identity::Keypair, multiaddr::Protocol, relay};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    tokio::time::timeout(Duration::from_secs(15), run()).await?
}

async fn run() -> Result<()> {
    let server = Keypair::generate_ed25519();
    let callee = Keypair::generate_ed25519();
    let caller = Keypair::generate_ed25519();
    let a = callee.public().to_peer_id();
    let b = caller.public().to_peer_id();
    let mut lighthouse = Node::new(
        server,
        Config {
            members: [a, b].into(),
            serve_relay: true,
            listed: true,
            max_reservations: 0,
            ..Default::default()
        },
    )?;
    lighthouse.listen("/ip4/127.0.0.1/tcp/0".parse()?)?;
    let addr = loop {
        if let Event::NewListenAddr { address, .. } = lighthouse.next_event().await {
            break address;
        }
    };
    lighthouse.announce(addr.clone())?;
    let pin = addr.with(Protocol::P2p(lighthouse.id()));
    println!("Lighthouse {pin}");
    let mut callee = Node::new(
        callee,
        Config {
            members: [b, lighthouse.id()].into(),
            lighthouses: vec![pin],
            ..Default::default()
        },
    )?;
    let mut caller = Node::new(
        caller,
        Config {
            members: [a, lighthouse.id()].into(),
            max_reservations: 0,
            ..Default::default()
        },
    )?;

    let mut route = None;
    let mut accepted = false;
    let mut ping = None;
    loop {
        tokio::select! {
            event = lighthouse.next_event() => {
                if let Event::Behaviour(BehaviourEvent::Gate(relay::Event::CircuitReqAccepted {
                    src_peer_id, dst_peer_id, ..
                })) = event {
                    ensure!((src_peer_id, dst_peer_id) == (b, a));
                    accepted = true;
                }
            }
            event = callee.next_event() => {
                if let Event::NewListenAddr { address, .. } = event
                    && address.iter().any(|p| p == Protocol::P2pCircuit) {
                    println!("Reserved {address}");
                    caller.dial(address)?;
                }
            }
            event = caller.next_event() => match event {
                Event::ConnectionEstablished { connection_id, endpoint, peer_id, .. } if peer_id == a => {
                    ensure!(endpoint.is_relayed());
                    route = Some(connection_id);
                }
                Event::Behaviour(BehaviourEvent::Ping(event)) if Some(event.connection) == route => {
                    ping = Some(event.result?);
                }
                Event::OutgoingConnectionError { error, .. } => return Err(error.into()),
                _ => {}
            }
        }
        if accepted && let Some(rtt) = ping {
            println!("Relayed ping succeeded in {rtt:?}");
            break;
        }
    }
    lighthouse.revoke(a);
    loop {
        tokio::select! {
            _ = lighthouse.next_event() => {}
            _ = callee.next_event() => {}
            event = caller.next_event() => {
                if let Event::ConnectionClosed { connection_id, .. } = event
                    && Some(connection_id) == route {
                    println!("Revocation closed the circuit");
                    return Ok(());
                }
            }
        }
    }
}

#[tokio::test]
async fn relay_and_revoke() -> Result<()> {
    tokio::time::timeout(Duration::from_secs(10), run()).await?
}
