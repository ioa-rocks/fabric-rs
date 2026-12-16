//! Only authenticated members may request a dial-back. Dial the observed
//! source IP, with the requester's PeerId pinned, from a fresh transport.
use super::protocol::{self, Callback};
use crate::{Config, Event, Node, autorelay::is_direct, gate::direct_ip, wire};
use anyhow::{Result, ensure};
use futures::AsyncWriteExt;
use libp2p::{Multiaddr, PeerId, Stream, identity::Keypair, multiaddr::Protocol};
use prost::Message;
use std::{net::IpAddr, time::Duration};
use tokio::time::timeout;

fn target(raw: &[u8], peer: PeerId, ip: IpAddr) -> Option<Multiaddr> {
    let mut addr = Multiaddr::try_from(raw.to_vec()).ok()?;
    if let Some(Protocol::P2p(id)) = addr.iter().last() {
        if id != peer {
            return None;
        }
        addr.pop();
    }
    (is_direct(&addr) && direct_ip(&addr) == Some(ip)).then_some(addr)
}

pub(super) async fn serve(peer: PeerId, ip: IpAddr, mut stream: Stream) -> Result<()> {
    let req = protocol::read_request(&mut stream).await?;
    let Some((index, addr)) = req
        .addrs
        .iter()
        .take(16)
        .enumerate()
        .find_map(|(i, raw)| Some((i, target(raw, peer, ip)?)))
    else {
        return protocol::respond(&mut stream, None, 0).await;
    };
    let mut dialer = Node::new(Keypair::generate_ed25519(), Config::default())?;
    dialer.dial(addr.with(Protocol::P2p(peer)))?;
    let status = match timeout(Duration::from_secs(6), connect(&mut dialer, peer)).await {
        Ok(true) => match callback(&mut dialer, peer, req.nonce).await {
            Ok(()) => protocol::OK,
            Err(_) => protocol::STREAM_ERROR,
        },
        _ => protocol::FAILED,
    };
    protocol::respond(&mut stream, Some(index), status).await?;
    stream.close().await?;
    Ok(())
}

async fn connect(node: &mut Node, peer: PeerId) -> bool {
    loop {
        match node.next_event().await {
            Event::ConnectionEstablished { peer_id, .. } => return peer_id == peer,
            Event::OutgoingConnectionError { .. } => return false,
            _ => {}
        }
    }
}

async fn callback(node: &mut Node, peer: PeerId, nonce: u64) -> Result<()> {
    let mut control = node.swarm.behaviour().streams.new_control();
    let send = async move {
        let mut stream = control.open_stream(peer, protocol::BACK).await?;
        wire::write(64, &mut stream, Callback { nonce }.encode_to_vec()).await?;
        let reply = wire::read(64, &mut stream).await?;
        ensure!(
            reply.is_empty() || reply == [8, 0],
            "invalid dial-back acknowledgement"
        );
        Ok(())
    };
    tokio::pin!(send);
    loop {
        tokio::select! {
            result = &mut send => return result,
            event = node.next_event() => if matches!(event, Event::ConnectionClosed{..}) {
                anyhow::bail!("lost dial-back connection")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_return_to_the_authenticated_source() {
        let peer = PeerId::random();
        let ip = "192.0.2.1".parse().unwrap();
        let check = |text: &str| target(&text.parse::<Multiaddr>().unwrap().to_vec(), peer, ip);
        let tcp = "/ip4/192.0.2.1/tcp/4517";
        assert!(check(tcp).is_some());
        assert!(check(&format!("{tcp}/p2p/{peer}")).is_some());
        assert!(check(&format!("{tcp}/p2p/{}", PeerId::random())).is_none());
        assert!(check(&format!("{tcp}/p2p-circuit")).is_none());
        assert!(check("/ip4/192.0.2.2/tcp/4517").is_none());
        assert!(check("/dns4/other.example/tcp/4517").is_none());
    }
}
