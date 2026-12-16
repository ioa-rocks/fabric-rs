//! Datagram pairs stand in for kernel interfaces. The swarm and DNS listeners are real.
use super::*;
use crate::{Config, Event, Node};
use hickory_proto::{
    op::{Message, Query, ResponseCode},
    rr::{Name, RData, RecordType, rdata::A},
};
use libp2p::{identity::Keypair, multiaddr::Protocol};
use std::{net::Ipv4Addr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket, UnixDatagram},
    time::timeout,
};

fn member(peer: PeerId, name: &str, cidr: &str) -> Member {
    Member {
        fingerprint: String::new(),
        did: String::new(),
        id: [1; 32],
        issued: 1,
        starts: 1,
        chain: crate::authority::Chain::fixture(peer, [1; 32], 1, u64::MAX),
        expires: u64::MAX,
        name: name.into(),
        peer,
        tun: cidr.parse().ok(),
    }
}

fn routes(local: &Member, others: &[&Member]) -> Routes {
    let members = std::iter::once(local)
        .chain(others.iter().copied())
        .map(|m| (m.peer, m))
        .collect();
    let online = others.iter().map(|m| m.peer).collect();
    Routes::build(local.peer, &members, online, None).unwrap()
}

fn packet(src: u8, dst: u8) -> [u8; 21] {
    let mut p = [0; 21];
    p[0] = 0x45;
    p[3] = 21;
    p[12..16].copy_from_slice(&[100, 64, 0, src]);
    p[16..20].copy_from_slice(&[100, 64, 0, dst]);
    p
}

#[test]
fn both_endpoints_and_header_are_checked_for_every_packet() {
    let a = member(PeerId::random(), "alpha", "100.64.0.1/24");
    let mut b = member(PeerId::random(), "beta", "100.64.0.2/24");
    b.expires = 20;
    let c = member(PeerId::random(), "gamma", "100.64.0.3/24");
    let r = routes(&a, &[&b, &c]);
    assert_eq!(r.outbound(&packet(1, 2), 19), Some(b.peer));
    assert!(r.inbound(b.peer, &packet(2, 1), 19));
    assert!(!r.inbound(b.peer, &packet(3, 1), 19));
    assert!(!r.inbound(b.peer, &packet(2, 3), 19));
    assert_eq!(r.outbound(&packet(2, 3), 19), None);
    assert_eq!(r.outbound(&packet(1, 2), 20), None);
    assert!(!r.inbound(b.peer, &packet(2, 1), 20));
    assert_eq!(r.resolve("beta", 20), None);

    for (offset, byte) in [(0, 0x65), (0, 0x44), (0, 0x4f), (3, 20), (3, 22), (16, 101)] {
        let mut bad = packet(1, 2);
        bad[offset] = byte;
        assert!(r.outbound(&bad, 19).is_none());
    }
    assert!(r.outbound(&[0; 19], 19).is_none());
}

#[test]
fn ambiguous_or_out_of_scope_routes_are_omitted() {
    let a = member(PeerId::random(), "alpha", "100.64.0.1/24");
    let b = member(PeerId::random(), "beta", "100.64.0.2/24");
    let alias = member(PeerId::random(), "other", "100.64.0.2/24");
    let r = routes(&a, &[&b, &alias]);
    assert!(r.outbound(&packet(1, 2), 1).is_none());
    assert!(r.resolve("beta", 1).is_none());
    for cidr in ["", "100.64.1.2/24", "100.64.0.0/24", "100.64.0.255/24"] {
        let outside = member(PeerId::random(), "remote", cidr);
        assert!(routes(&a, &[&outside]).resolve("remote", 1).is_none());
    }
    let duplicate = member(PeerId::random(), "BETA", "100.64.0.3/24");
    assert!(routes(&a, &[&b, &duplicate]).resolve("beta", 1).is_none());
}

fn query(name: &str, kind: RecordType) -> Vec<u8> {
    let mut msg = Message::query();
    msg.metadata.id = 42;
    msg.add_query(Query::query(Name::from_ascii(name).unwrap(), kind));
    msg.to_vec().unwrap()
}

#[tokio::test]
async fn dns_tcp_and_udp_use_the_live_roster() -> Result<()> {
    let a = member(PeerId::random(), "alpha", "100.64.0.1/24");
    let b = member(PeerId::random(), "beta", "100.64.0.2/24");
    let (view, rx) = watch::channel(routes(&a, &[&b]));
    let server = dns::Server::bind(Ipv4Addr::LOCALHOST, 0).await?;
    let addr = server.local_addr()?;
    let task = tokio::spawn(server.run(rx, "fabric".into()));
    let udp = UdpSocket::bind("127.0.0.1:0").await?;
    udp.connect(addr).await?;
    let mut buf = [0; 1024];
    for (name, kind, code) in [
        ("BeTa.Fabric.", RecordType::A, ResponseCode::NoError),
        ("beta.fabric.", RecordType::AAAA, ResponseCode::NoError),
        ("x.beta.fabric.", RecordType::A, ResponseCode::Refused),
        ("other.test.", RecordType::A, ResponseCode::Refused),
        ("absent.fabric.", RecordType::A, ResponseCode::NXDomain),
    ] {
        udp.send(&query(name, kind)).await?;
        let n = timeout(Duration::from_secs(2), udp.recv(&mut buf)).await??;
        let reply = Message::from_vec(&buf[..n])?;
        assert_eq!(reply.metadata.id, 42);
        assert!(reply.metadata.authoritative);
        assert_eq!(reply.metadata.response_code, code);
        if kind == RecordType::A && code == ResponseCode::NoError {
            assert_eq!(
                reply.answers[0].data,
                RData::A(A(Ipv4Addr::new(100, 64, 0, 2)))
            );
            assert_eq!(reply.answers[0].ttl, 30);
        } else {
            assert!(reply.answers.is_empty())
        }
    }
    let mut tcp = TcpStream::connect(addr).await?;
    for expected in [ResponseCode::NoError, ResponseCode::NXDomain] {
        let q = query("beta.fabric.", RecordType::A);
        tcp.write_u16(q.len() as u16).await?;
        tcp.write_all(&q).await?;
        let n = tcp.read_u16().await? as usize;
        tcp.read_exact(&mut buf[..n]).await?;
        assert_eq!(
            Message::from_vec(&buf[..n])?.metadata.response_code,
            expected
        );
        view.send_replace(routes(&a, &[]));
    }
    task.abort();
    Ok(())
}

impl bridge::Device for UnixDatagram {
    async fn receive(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.recv(buf).await
    }
    fn inject(&self, p: &[u8]) -> io::Result<usize> {
        self.try_send(p)
    }
}

#[tokio::test]
async fn real_streams_exchange_multiple_packets_and_stop_on_removal() -> Result<()> {
    let ka = Keypair::generate_ed25519();
    let kb = Keypair::generate_ed25519();
    let a = member(ka.public().to_peer_id(), "a", "100.64.0.1/24");
    let b = member(kb.public().to_peer_id(), "b", "100.64.0.2/24");
    let config = |peer| Config {
        members: HashSet::from([peer]),
        ..Default::default()
    };
    let mut left = Node::new(ka, config(b.peer))?;
    let mut right = Node::new(kb, config(a.peer))?;
    let mut tasks = JoinSet::new();
    let mut mapped = routes(&a, &[&b]);
    mapped.interface = "100.64.1.1/24".parse()?;
    let (tx, rx) = watch::channel(mapped);
    let (_other, other_rx) = watch::channel(routes(&b, &[&a]));
    let mut attach = |node: &Node, view| -> Result<UnixDatagram> {
        let (kernel, device) = UnixDatagram::pair()?;
        let mut control = node.swarm.behaviour().streams.new_control();
        let inbound = control.accept(bridge::PROTOCOL)?;
        tasks.spawn(bridge::run(device, control, inbound, view));
        Ok(kernel)
    };
    let src = attach(&left, rx)?;
    let dst = attach(&right, other_rx)?;
    right.listen("/ip4/127.0.0.1/tcp/0".parse()?)?;
    let test = async {
        loop {
            if let Event::NewListenAddr { address, .. } = right.next_event().await {
                left.dial(address.with(Protocol::P2p(b.peer)))?;
                break;
            }
        }
        let mut online = HashSet::new();
        while online.len() < 2 {
            let e = tokio::select! {e=left.next_event()=>e,e=right.next_event()=>e};
            if let Event::ConnectionEstablished { peer_id, .. } = e {
                online.insert(peer_id);
            }
        }
        let mut buf = [0; 100];
        let packets = async {
            for (from, to, source, target) in [(&src, &dst, 1, 2), (&dst, &src, 2, 1)] {
                for n in 0..4 {
                    let packet =
                        |subnet| datagram(subnet, source, target, 1, vec![8, 0, 0, 0, 0, 1, 0, n]);
                    from.send(&packet(u8::from(source == 1))).await?;
                    let size = to.recv(&mut buf).await?;
                    assert_eq!(&buf[..size], packet(u8::from(target == 1)));
                }
            }
            tx.send_replace(routes(&a, &[]));
            let mut revoked = packet(2, 1);
            revoked[9] = 1;
            dst.send(&revoked).await?;
            assert!(
                timeout(Duration::from_millis(150), src.recv(&mut buf))
                    .await
                    .is_err()
            );
            Ok::<_, anyhow::Error>(())
        };
        tokio::pin!(packets);
        loop {
            tokio::select! {
                _=left.next_event()=>{},
                _=right.next_event()=>{},
                result=&mut packets=>break result,
            }
        }
    };
    timeout(Duration::from_secs(6), test).await??;
    Ok(())
}

#[test]
fn peer_filter_covers_dns_and_both_packet_directions() {
    let a = member(PeerId::random(), "desk", "100.64.0.1/24");
    let b = member(PeerId::random(), "backend", "100.64.0.2/24");
    let c = member(PeerId::random(), "guest", "100.64.0.3/24");
    let build = |third: &Member| {
        let members = HashMap::from([(a.peer, &a), (b.peer, &b), (third.peer, third)]);
        Routes::build(
            a.peer,
            &members,
            HashSet::from([b.peer, third.peer]),
            Some(&HashSet::from([b.peer])),
        )
        .unwrap()
    };
    let r = build(&c);
    assert_eq!(r.outbound(&packet(1, 2), 1), Some(b.peer));
    assert!(r.inbound(b.peer, &packet(2, 1), 1));
    assert!(r.resolve("backend", 1).is_some());
    assert_eq!(r.outbound(&packet(1, 3), 1), None);
    assert!(!r.inbound(c.peer, &packet(3, 1), 1));
    assert!(r.resolve("guest", 1).is_none());
    let alias = member(c.peer, "guest", "100.64.0.2/24");
    assert!(build(&alias).resolve("backend", 1).is_none());
}

#[test]
fn mapped_addresses_are_local_only_and_cannot_bypass_admissions() {
    let bob = member(PeerId::random(), "bob", "100.64.0.3/24");
    let alice = member(PeerId::random(), "alice", "100.64.0.2/24");
    let mut r = routes(&bob, &[&alice]);
    r.interface = "100.64.1.3/24".parse().unwrap();
    assert_eq!(r.resolve("alice", 1), Some(Ipv4Addr::new(100, 64, 1, 2)));
    assert_eq!(
        r.local_ip(bob.peer, bob.tun.unwrap().addr(), 1),
        Some(r.interface)
    );
    let mut p = packet(3, 2);
    p[9] = 1;
    assert!(r.device_packet(&mut p, 1).is_none());
    p[14] = 1;
    assert!(r.device_packet(&mut p, 1).is_none());
    p[18] = 1;
    assert_eq!(r.device_packet(&mut p, 1), Some(alice.peer));
    assert_eq!((p[14], p[18]), (0, 0));
    let mut p = packet(2, 3);
    p[9] = 1;
    assert!(!r.to_device(PeerId::random(), &mut p, 1));
    assert!(r.to_device(alice.peer, &mut p, 1));
    assert_eq!((p[14], p[18]), (1, 1));
    assert!(!r.to_device(alice.peer, &mut p, 1));
}

// Independent full checksums for the translated packets, including the
// IPv4 pseudo-header for TCP and UDP.
fn checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0u32;
    for word in bytes.chunks(2) {
        sum += u32::from(u16::from_be_bytes([
            word[0],
            word.get(1).copied().unwrap_or(0),
        ]));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn datagram(subnet: u8, src: u8, dst: u8, protocol: u8, mut data: Vec<u8>) -> Vec<u8> {
    let mut p = packet(src, dst)[..20].to_vec();
    p[14] = subnet;
    p[18] = subnet;
    p[9] = protocol;
    p[8] = 64;
    p[2..4].copy_from_slice(&((data.len() + 20) as u16).to_be_bytes());
    let ip = checksum(&p);
    p[10..12].copy_from_slice(&ip.to_be_bytes());
    let (offset, value) = if protocol == 1 {
        (2, checksum(&data))
    } else {
        let mut pseudo = p[12..20].to_vec();
        pseudo.extend([0, protocol]);
        pseudo.extend((data.len() as u16).to_be_bytes());
        pseudo.extend(&data);
        (if protocol == 6 { 16 } else { 6 }, checksum(&pseudo))
    };
    data[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
    p.extend(data);
    p
}

#[test]
fn prefix_changes_preserve_transport_and_icmp_checksums() {
    let wire = "100.64.0.0/24".parse().unwrap();
    let local = "100.64.1.0/24".parse().unwrap();
    for proto in [6, 17] {
        let make = |prefix| datagram(prefix, 1, 2, proto, vec![0; 31]);
        let mut p = make(0);
        translate::rewrite(&mut p, wire, local).unwrap();
        assert_eq!(p, make(1));
        translate::rewrite(&mut p, local, wire).unwrap();
        assert_eq!(p, make(0));
        for n in [28, 51] {
            let error = |prefix| {
                let mut body = vec![3, 3, 0, 0, 0, 0, 0, 0];
                body.extend(&make(prefix)[..n]);
                datagram(prefix, 2, 1, 1, body)
            };
            let mut p = error(0);
            translate::rewrite(&mut p, wire, local).unwrap();
            assert_eq!(p, error(1));
        }
    }
    let mut udp = datagram(0, 1, 2, 17, vec![0; 8]);
    udp[26..28].fill(0);
    translate::rewrite(&mut udp, wire, local).unwrap();
    assert_eq!(&udp[26..28], &[0, 0]);

    // TCP checksum in the second fragment.
    let fragment = |prefix| {
        let mut p = datagram(prefix, 1, 2, 6, vec![0; 31]);
        p.drain(20..36);
        p[3] = 35;
        p[7] = 2;
        p[10..12].fill(0);
        let sum = checksum(&p[..20]);
        p[10..12].copy_from_slice(&sum.to_be_bytes());
        p
    };
    let mut p = fragment(0);
    translate::rewrite(&mut p, wire, local).unwrap();
    assert_eq!(p, fragment(1));
}
