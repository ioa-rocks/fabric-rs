//! Native circle administration. Owner operations publish signed
//! statements. The network process never opens the owner's key.
mod allocation;
pub mod bootstrap;
mod bundle;
pub mod cli;
pub mod config;
mod files;
pub(crate) use files::write as write_atomic;
mod grants;
pub(crate) use grants::delegate;
pub mod import;
mod issue;
mod keys;
pub mod operator;
mod renew;
pub mod request;
mod rotation;
mod scope;
pub mod selection;
mod target;
mod verify;

use crate::{auth, mesh::ledger::Ledger};
use anyhow::{Result, ensure};
use ipnet::Ipv4Net;
use libp2p::{Multiaddr, multiaddr::Protocol};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;

fn label(text: &str) -> Result<()> {
    ensure!(
        !matches!(text, "" | "." | "..")
            && text.len() <= 128
            && !text.contains(['/', '\\'])
            && !text.chars().any(|c| c.is_control() || c.is_whitespace()),
        "invalid name"
    );
    Ok(())
}

#[derive(Serialize, Deserialize)]
struct Card {
    name: String,
    did: String,
    #[serde(default)]
    prefix: String,
    #[serde(default)]
    gates: Vec<String>,
}

impl Card {
    fn subnet(&self) -> Result<Option<Ipv4Net>> {
        if self.prefix.is_empty() {
            return Ok(None);
        }
        let prefix: Ipv4Net = self.prefix.parse()?;
        ensure!(
            prefix == prefix.trunc() && prefix.prefix_len() <= 30,
            "expected IPv4 network with usable hosts"
        );
        Ok(Some(prefix))
    }

    fn validate(&self) -> Result<()> {
        label(&self.name)?;
        auth::key(&self.did)?;
        self.subnet()?;
        for gate in &self.gates {
            let mut addr: Multiaddr = gate.parse()?;
            ensure!(
                matches!(addr.pop(), Some(Protocol::P2p(_)))
                    && matches!(
                        addr.iter().last(),
                        Some(Protocol::Tcp(_) | Protocol::QuicV1)
                    )
                    && !addr
                        .iter()
                        .any(|p| matches!(p, Protocol::P2p(_) | Protocol::P2pCircuit)),
                "gate must be a direct multiaddr ending in /p2p/ID"
            );
        }
        Ok(())
    }
}

fn apply(ledger: &mut Ledger, raw: ByteBuf) -> Result<()> {
    let member = ledger.admission(&raw)?;
    let (peer, id) = (member.peer, member.id);
    ledger.admit(member, raw);
    ensure!(
        ledger
            .live(auth::now()?)
            .get(&peer)
            .is_some_and(|m| m.id == id),
        "admission expired, revoked or superseded"
    );
    Ok(())
}

// Local resource clients use the merged roster even while up is stopped.
// Owner decryption stays on the side of the CLI that requested a signature.
pub(crate) fn local_ledger(root: &std::path::Path) -> Result<(Ledger, libp2p::PeerId)> {
    let workspace = files::Workspace::open(root, false)?;
    let (_, ledger, _) = workspace.load()?;
    Ok((ledger, workspace.device.public().to_peer_id()))
}

pub(crate) fn owner_signer(
    root: &std::path::Path,
    pass: Option<&std::path::Path>,
) -> Result<(String, libp2p::identity::Keypair)> {
    let workspace = files::Workspace::open(root, false)?;
    let (card, ledger, path) = workspace.load()?;
    Ok((card.did.clone(), keys::owner(&path, ledger.signer(), pass)?))
}

#[cfg(test)]
mod tests;
