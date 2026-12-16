use std::time::Duration;

use anyhow::Result;
use fabric_rs::{BehaviourEvent, Config, Event, Node};
use libp2p::{
    Multiaddr, PeerId, identity::Keypair, multiaddr::Protocol, relay, swarm::ListenError,
};
use tokio::time::timeout;

const TCP: &str = "/ip4/127.0.0.1/tcp/0";
const QUIC: &str = "/ip4/127.0.0.1/udp/0/quic-v1";
const DEADLINE: Duration = Duration::from_secs(8);

async fn listen(node: &mut Node, addr: &str) -> Result<Multiaddr> {
    node.listen(addr.parse()?)?;
    loop {
        if let Event::NewListenAddr { address, .. } = node.next_event().await {
            return Ok(address);
        }
    }
}

async fn lighthouse(members: &[PeerId]) -> Result<(Node, Multiaddr)> {
    let mut node = Node::new(
        Keypair::generate_ed25519(),
        Config {
            serve_relay: true,
            listed: true,
            members: members.iter().copied().collect(),
            max_reservations: 0,
            ..Default::default()
        },
    )?;
    let addr = listen(&mut node, TCP).await?;
    node.announce(addr.clone())?;
    let id = node.id();
    Ok((node, addr.with(Protocol::P2p(id))))
}

#[tokio::test]
async fn dark_refuses_unknown_before_identify_and_revoked_even_if_listed() -> Result<()> {
    timeout(DEADLINE, async {
        for listed in [false, true] {
            let mut stranger = Node::new(Keypair::generate_ed25519(), Config::default())?;
            let mut server = Node::new(Keypair::generate_ed25519(), Config {
                listed,
                revoked: if listed { [stranger.id()].into() } else { Default::default() },
                ..Default::default()
            })?;
            let addr = listen(&mut server, TCP).await?.with(Protocol::P2p(server.id()));
            stranger.dial(addr.clone())?;
            loop {
                tokio::select! {
                    _ = stranger.next_event() => {}
                    event = server.next_event() => match event {
                        Event::IncomingConnectionError { error: ListenError::Denied { .. }, .. } => break,
                        Event::ConnectionEstablished { .. } | Event::Behaviour(BehaviourEvent::Identify(_)) => panic!("admitted stranger"),
                        _ => {}
                    }
                }
            }
            stranger.revoke(server.id());
            assert!(stranger.dial(addr).is_err());
        }
        Ok(())
    }).await?
}

#[tokio::test]
async fn direct_member_ping_over_tcp_and_quic() -> Result<()> {
    timeout(DEADLINE, async {
        for transport in [TCP,QUIC] {
            let mut client = Node::new(Keypair::generate_ed25519(), Config::default())?;
            let mut server = Node::new(Keypair::generate_ed25519(), Config {
                members: [client.id()].into(), ..Default::default()
            })?;
            client.dial(listen(&mut server,transport).await?.with(Protocol::P2p(server.id())))?;
            loop {
                tokio::select! {
                    _ = server.next_event() => {}
                    event = client.next_event() => if let Event::Behaviour(BehaviourEvent::Ping(ping)) = event {
                        assert_eq!(ping.peer, server.id());
                        ping.result?;
                        break;
                    }
                }
            }
        }
        Ok(())
    }).await?
}

#[tokio::test]
async fn listed_stranger_can_connect_but_cannot_reserve() -> Result<()> {
    timeout(DEADLINE, async {
        let (mut server, pin) = lighthouse(&[]).await?;
        let mut stranger = Node::new(Keypair::generate_ed25519(), Config {
            members: [server.id()].into(), lighthouses: vec![pin], ..Default::default()
        })?;
        let mut admitted = false;
        loop {
            tokio::select! {
                event = server.next_event() => match event {
                    Event::ConnectionEstablished { .. } => admitted = true,
                    Event::Behaviour(BehaviourEvent::Gate(relay::Event::ReservationReqAccepted { .. })) => panic!("reserved for stranger"),
                    _ => {}
                },
                event = stranger.next_event() => match event {
                    Event::NewListenAddr { .. } => panic!("reserved for stranger"),
                    Event::ListenerClosed { .. } => { assert!(admitted); break; }
                    _ => {}
                }
            }
        }
        Ok(())
    }).await?
}

#[tokio::test]
async fn one_slot_fails_over_after_lighthouse_loss() -> Result<()> {
    timeout(DEADLINE, async {
        let key = Keypair::generate_ed25519();
        let members = [key.public().to_peer_id()];
        let (mut first, a) = lighthouse(&members).await?;
        let (mut second, b) = lighthouse(&members).await?;
        let mut client = Node::new(key, Config {
            members: [first.id(), second.id()].into(),
            lighthouses: vec![a.clone(),a.clone(),b.clone()], max_reservations: 1,
            ..Default::default()
        })?;
        for (server, addr) in [(&mut first, a), (&mut second,b)] {
            loop {
                tokio::select! {
                    _ = server.next_event() => {}
                    event = client.next_event() => if let Event::NewListenAddr { address, .. } = event {
                        assert_eq!(address, addr.with(Protocol::P2pCircuit).with(Protocol::P2p(client.id())));
                        break;
                    }
                }
            }
            server.revoke(client.id());
            loop {
                tokio::select! {
                    _ = server.next_event() => {}
                    event = client.next_event() => if matches!(event, Event::ListenerClosed { .. }) { break; }
                }
            }
        }
        Ok(())
    }).await?
}

#[tokio::test]
async fn identify_discovers_connected_member_relay_without_pin() -> Result<()> {
    timeout(DEADLINE, async {
        let key = Keypair::generate_ed25519();
        let (mut server, pin) = lighthouse(&[key.public().to_peer_id()]).await?;
        let mut client = Node::new(key, Config {
            members: [server.id()].into(), ..Default::default()
        })?;
        client.dial(pin.clone())?;
        loop {
            tokio::select! {
                _ = server.next_event() => {}
                event = client.next_event() => if let Event::NewListenAddr { address, .. } = event {
                    assert_eq!(address, pin.with(Protocol::P2pCircuit).with(Protocol::P2p(client.id())));
                    break;
                }
            }
        }
        Ok(())
    }).await?
}

#[tokio::test]
async fn listed_connection_expires_after_grace() -> Result<()> {
    let mut server = Node::new(
        Keypair::generate_ed25519(),
        Config {
            listed: true,
            ..Default::default()
        },
    )?;
    let mut client = Node::new(
        Keypair::generate_ed25519(),
        Config {
            members: [server.id()].into(),
            ..Default::default()
        },
    )?;
    client.dial(
        listen(&mut server, TCP)
            .await?
            .with(Protocol::P2p(server.id())),
    )?;
    timeout(DEADLINE,async {
        loop {
            tokio::select! {
                _ = client.next_event() => {}
                event = server.next_event() => if matches!(event,Event::ConnectionEstablished {..}) {break;}
            }
        }
    }).await?;
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(31)).await;
    tokio::time::resume();
    timeout(DEADLINE, async {
        loop {
            tokio::select! {
                _ = client.next_event() => {}
                event = server.next_event() => if let Event::ConnectionClosed {peer_id,..} = event {
                    assert_eq!(peer_id, client.id());
                    break;
                }
            }
        }
    })
    .await?;
    Ok(())
}

// Unlike mesh recovery via an updated signed record, these nodes only dial
// the gate and a circuit. DCUtR has to arrange the direct connection.
#[tokio::test]
async fn relay_coordinates_direct_quic_upgrade() -> Result<()> {
    timeout(DEADLINE, async {
        let a = Keypair::generate_ed25519();
        let b = Keypair::generate_ed25519();
        let src = a.public().to_peer_id();
        let dst = b.public().to_peer_id();
        let mut gate = Node::new(
            Keypair::generate_ed25519(),
            Config {
                members: [src, dst].into(),
                serve_relay: true,
                max_reservations: 0,
                ..Default::default()
            },
        )?;
        let public = listen(&mut gate, QUIC).await?;
        gate.announce(public.clone())?;
        let pin = public.with(Protocol::P2p(gate.id()));
        let mut caller = Node::new(
            a,
            Config {
                members: [dst, gate.id()].into(),
                max_reservations: 0,
                ..Default::default()
            },
        )?;
        let mut receiver = Node::new(
            b,
            Config {
                members: [src, gate.id()].into(),
                lighthouses: vec![pin.clone()],
                ..Default::default()
            },
        )?;
        caller.listen(QUIC.parse()?)?;
        receiver.listen(QUIC.parse()?)?;
        caller.dial(pin)?;
        let mut candidates = [false; 2];
        let mut reserved = None;
        let mut relayed = false;
        // Both simultaneous QUIC dials can succeed. Match the exact
        // connection reported by DCUtR even when a second one arrives.
        let mut direct = std::collections::HashSet::new();
        let mut punched = None;
        let mut pinged = std::collections::HashSet::new();
        loop {
            let (side, event) = tokio::select! {
                _ = gate.next_event() => continue,
                event = caller.next_event() => (0, event),
                event = receiver.next_event() => (1, event),
            };
            match event {
                Event::NewExternalAddrCandidate { address }
                    if address.iter().any(|p| p == Protocol::QuicV1) =>
                {
                    candidates[side] = true;
                }
                Event::NewListenAddr { address, .. }
                    if side == 1 && address.iter().any(|p| p == Protocol::P2pCircuit) =>
                {
                    reserved = Some(address);
                }
                Event::ConnectionEstablished {
                    peer_id,
                    connection_id,
                    endpoint,
                    ..
                } if side == 0 && peer_id == dst => {
                    if endpoint.is_relayed() {
                        relayed = true;
                    } else {
                        assert!(relayed);
                        direct.insert(connection_id);
                    }
                }
                Event::Behaviour(BehaviourEvent::Punch(e)) if side == 0 => {
                    assert_eq!(e.remote_peer_id, dst);
                    punched = Some(e.result?);
                }
                Event::Behaviour(BehaviourEvent::Ping(p))
                    if side == 0 && p.peer == dst && direct.contains(&p.connection) =>
                {
                    p.result?;
                    pinged.insert(p.connection);
                }
                _ => {}
            }
            if candidates == [true, true]
                && let Some(addr) = reserved.take()
            {
                caller.dial(addr)?;
            }
            if punched.is_some_and(|id| pinged.contains(&id)) {
                return Ok(());
            }
        }
    })
    .await?
}
