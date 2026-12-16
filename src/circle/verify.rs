//! Check new announcements with a temporary libp2p identity. The native
//! daemon may already be running and owns the real key and listeners.
use crate::{Config, Event, Node};
use anyhow::{Result, bail};
use futures::{StreamExt, stream};
use libp2p::{Multiaddr, PeerId, identity::Keypair};
use std::time::Duration;
use tokio::time::{Instant, timeout_at};

async fn identify(address: Multiaddr) -> Result<PeerId> {
    let mut verifier = Node::new(Keypair::generate_ed25519(), Config::default())?;
    // Only direct endpoints accepted by announce::expand reach here.
    verifier.swarm.dial(address)?;
    loop {
        match verifier.next_event().await {
            Event::ConnectionEstablished { peer_id, .. } => return Ok(peer_id),
            Event::OutgoingConnectionError { error, .. } => return Err(error.into()),
            _ => {}
        }
    }
}

pub(super) async fn announcements(
    addresses: Vec<Multiaddr>,
    expected: PeerId,
    force: bool,
) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut checks = stream::iter(addresses)
        .map(|addr| async move {
            let result = timeout_at(deadline, identify(addr.clone())).await;
            (addr, result)
        })
        .buffer_unordered(4);
    while let Some((addr, result)) = checks.next().await {
        match result {
            Ok(Ok(peer)) if peer == expected => println!("Verified {addr} as {expected}"),
            Ok(Ok(peer)) => {
                if !force {
                    bail!(
                        "{addr} reaches {peer}, expected {expected}. Check the announcement or use --force"
                    );
                }
                eprintln!("Warning: saving {addr} despite identity mismatch ({peer})");
            }
            // Offline gates and NATs without hairpin support are legitimate.
            _ => eprintln!("Warning: could not verify {addr} as {expected} before startup"),
        }
    }
    Ok(())
}
