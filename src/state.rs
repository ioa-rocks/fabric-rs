//! Shared node configuration. Only the native workspace CLI writes it.
use anyhow::{Context, Result, ensure};
use libp2p::{Multiaddr, PeerId, multiaddr::Protocol};
use serde::{Deserialize, Serialize};
use std::{fs, path::Path};

#[derive(Deserialize, Serialize)]
pub(crate) struct State {
    pub namespace_did: String,
    #[serde(skip)]
    pub circle_name: String,
    #[serde(default)]
    pub tun: String,
    #[serde(default)]
    pub dns: String,
    pub listen_addrs: Vec<String>,
    #[serde(default)]
    pub bootstrap: Option<Vec<String>>,
    #[serde(default)]
    pub listed: bool,
    #[serde(default)]
    pub queue_host: bool,
    #[serde(default)]
    pub queue_admin: Option<String>,
    #[serde(default)]
    pub relay: bool,
    #[serde(default)]
    pub announce_addrs: Option<Vec<String>>,
    #[serde(default)]
    pub no_vault: bool,
    #[serde(default)]
    pub participation: crate::participation::Participation,
    // Preserve other fields such as name, subnet and discovered_bootstrap.
    #[serde(flatten)]
    extra: std::collections::BTreeMap<String, serde_json::Value>,
}

#[derive(Deserialize)]
struct Circle {
    did: String,
    #[serde(default)]
    name: String,
}

impl State {
    pub(crate) fn subnet(&self) -> Option<ipnet::Ipv4Net> {
        self.extra.get("subnet")?.as_str()?.parse().ok()
    }

    pub(crate) fn open(dir: &Path) -> Result<(Self, std::path::PathBuf)> {
        let mut config: State = serde_json::from_slice(&fs::read(dir.join("config.json"))?)?;
        config.participation.validate()?;
        let root = &config.namespace_did;
        let mut circle = None;
        for item in fs::read_dir(dir.join("circles"))? {
            let entry = item?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let path = entry.path();
            let card: Circle = serde_json::from_slice(&fs::read(path.join("config.json"))?)?;
            if card.did == *root {
                ensure!(circle.is_none(), "ambiguous circle");
                config.circle_name = card.name;
                circle = Some(path);
            }
        }
        let circle = circle.context("no circle matching namespace_did")?;
        Ok((config, circle))
    }
}

pub(crate) struct Target {
    pub name: String,
    pub addrs: Vec<Multiaddr>,
}

impl Target {
    pub(crate) fn add(&mut self, mut addr: Multiaddr, peer: PeerId) {
        if let Some(Protocol::P2p(id)) = addr.iter().last() {
            if id != peer {
                return;
            }
            addr.pop();
        }
        // Direct transports only. Never use a cached third-party relay.
        if !addr
            .iter()
            .any(|p| matches!(p, Protocol::P2pCircuit | Protocol::P2p(_)))
            && matches!(
                addr.iter().last(),
                Some(Protocol::Tcp(_) | Protocol::QuicV1)
            )
            && !self.addrs.contains(&addr)
        {
            self.addrs.push(addr);
        }
    }
}

// Mirror state.Dir.ControlSocketPath, including the long-path fallback.
pub(crate) fn control_socket(dir: &Path) -> Result<std::path::PathBuf> {
    use sha2::{Digest, Sha256};
    let path = dir.join("control.sock");
    if path.as_os_str().len() < 100 {
        return Ok(path);
    }
    let absolute = std::path::absolute(dir)?;
    let hash = Sha256::digest(absolute.as_os_str().as_encoded_bytes());
    let suffix: String = hash[..6].iter().map(|byte| format!("{byte:02x}")).collect();
    Ok(std::env::temp_dir().join(format!("fabric-{suffix}.sock")))
}

pub(crate) fn lock_device(dir: &Path) -> Result<fs::File> {
    ensure!(
        !control_socket(dir)?.try_exists()?,
        "Go control socket present, stop Go first"
    );
    let device = fs::File::open(dir.join("device.key"))?;
    device
        .try_lock()
        .context("device key in use by another Rust process")?;
    Ok(device)
}
