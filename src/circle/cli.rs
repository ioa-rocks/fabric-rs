//! Headless enrollment and owner commands.
use super::{
    Card, apply,
    bundle::Bundle,
    files::{self, Workspace},
    issue::{self, Role, Terms},
    keys,
    scope::{Changes, Scope},
};
use crate::{auth, mesh::ledger::Ledger};
use anyhow::{Result, ensure};
use clap::{Args, Subcommand};
use libp2p::{Multiaddr, identity::Keypair};
use std::{
    fs,
    net::Ipv4Addr,
    path::{Path, PathBuf},
};

#[derive(Args)]
pub struct Device {
    #[arg(long)]
    state: PathBuf,
}

impl Device {
    pub fn run(self) -> Result<()> {
        let workspace = Workspace::open(&self.state, true)?;
        println!("{}", workspace.did()?);
        Ok(())
    }
}

#[derive(Args)]
pub(super) struct Listen {
    /// Listen on this address. Secondary circles default to ephemeral ports.
    #[arg(long)]
    listen: Vec<Multiaddr>,
}

impl Listen {
    pub(super) fn addresses(self, secondary: bool) -> Result<Vec<Multiaddr>> {
        if !self.listen.is_empty() {
            return Ok(self.listen);
        }
        let port = if secondary { 0 } else { 4517 };
        let mut addrs = vec![];
        for transport in [format!("udp/{port}/quic-v1"), format!("tcp/{port}")] {
            for ip in ["ip4/0.0.0.0", "ip6/::"] {
                addrs.push(format!("/{ip}/{transport}").parse()?);
            }
        }
        Ok(addrs)
    }
}

#[derive(Args)]
pub struct Join {
    #[command(flatten)]
    selection: super::selection::Selection,
    bundle: PathBuf,
    #[command(flatten)]
    addresses: Listen,
    /// Explicitly accept co-ownership and name the new device.
    #[arg(long)]
    owner_name: Option<String>,
    #[arg(long, requires = "owner_name")]
    passphrase_file: Option<PathBuf>,
}

impl Join {
    pub fn run(self) -> Result<()> {
        let bundle = Bundle::read(&self.bundle)?;
        let workspace = self
            .selection
            .enroll(Some(&bundle.config.did), self.owner_name.is_some())?;
        bundle.install(
            &workspace,
            &self.addresses.addresses(self.selection.secondary())?,
            self.owner_name.as_deref(),
            self.passphrase_file.as_deref(),
        )?;
        println!("Enrolled {}", workspace.did()?);
        Ok(())
    }
}

#[derive(Args)]
pub struct Circle {
    #[command(flatten)]
    selection: super::selection::Selection,
    /// Read one line from a private file. Otherwise prompt on the terminal.
    #[arg(long, global = true)]
    passphrase_file: Option<PathBuf>,
    /// Use this device's explicit administrator admission for signing.
    #[arg(long, global = true, conflicts_with = "passphrase_file")]
    delegated: bool,
    #[command(subcommand)]
    action: Action,
}

#[derive(Args)]
struct Output {
    #[arg(long)]
    out: PathBuf,
    /// Bootstrap multiaddr ending in /p2p/ID. Repeat to supply several.
    #[arg(long)]
    gate: Vec<Multiaddr>,
}

impl Output {
    fn configure(&self, card: &mut Card) -> Result<()> {
        ensure!(!self.out.try_exists()?, "output already exists");
        if !self.gate.is_empty() {
            card.gates = self.gate.iter().map(ToString::to_string).collect();
        }
        card.validate()
    }
}

#[derive(Subcommand)]
enum Action {
    /// Manage scoped worker credentials and cross-circle grants.
    #[command(subcommand)]
    Grant(super::grants::Action),
    /// Create a new owner and enroll this device.
    Init {
        #[arg(long)]
        name: String,
        #[arg(long)]
        device: String,
        /// Use an empty string for a circle without an overlay.
        #[arg(long, default_value = "100.64.0.0/24")]
        subnet: String,
        #[command(flatten)]
        addresses: Listen,
    },
    /// List the home and secondary circles on this device.
    Held,
    /// Disable a secondary circle locally, keeping its keys and data.
    Retire,
    /// Re-enable a retired local circle.
    Resume,
    /// Show the effective roster, including changes learned by the node.
    List {
        /// Show expired admissions still available for renewal.
        #[arg(long)]
        lapsed: bool,
    },
    /// Report or renew live admissions approaching expiry.
    Expiring(super::renew::Expiring),
    /// Export the current co-owner key. Transfer the passphrase separately.
    Export {
        #[command(flatten)]
        output: Output,
    },
    /// Sign a handover, replace the owner key and renew this device.
    ///
    /// Go Vault cannot verify successor signatures. Migrate Go Vault peers
    /// before rotating the owner key.
    Rotate {
        /// Invalidate all authority issued by the outgoing key.
        #[arg(long)]
        compromised: bool,
    },
    /// Re-encrypt this copy of the owner key.
    Passphrase {
        #[arg(long)]
        new_passphrase_file: Option<PathBuf>,
    },
    /// Issue a device-only bundle for an Ed25519 DID.
    Admit {
        did: String,
        /// Acknowledge removals after the old terms have aged out.
        #[arg(long)]
        restore: bool,
        #[arg(long)]
        name: String,
        #[arg(long, value_enum, default_value = "device")]
        role: Role,
        /// Comma-separated tun, vault and astral, or mesh or full.
        #[arg(long, conflicts_with = "no_overlay")]
        scope: Option<Scope>,
        #[arg(long)]
        ip: Option<Ipv4Addr>,
        /// Reserve an allocation range for an administrator.
        #[arg(long)]
        delegate_subnet: Option<ipnet::Ipv4Net>,
        #[arg(long,conflicts_with_all=["ip","delegate_subnet"])]
        no_overlay: bool,
        #[command(flatten)]
        output: Output,
    },
    /// Renew existing terms or explicitly change scope or address.
    Renew {
        /// DID, exact name, PeerId or fingerprint. ID prefixes need at least eight characters.
        #[arg(value_name = "DEVICE")]
        did: String,
        /// Comma-separated tun, vault and astral, or mesh or full.
        #[arg(long)]
        scope: Option<Scope>,
        #[arg(long)]
        ip: Option<Ipv4Addr>,
        #[command(flatten)]
        output: Output,
    },
    /// Remove a device. Revoking the local device requires its full DID.
    Revoke {
        /// DID, exact name, PeerId or fingerprint. ID prefixes need at least eight characters.
        #[arg(value_name = "DEVICE")]
        did: String,
    },
    /// Re-admit a removed device and acknowledge all known removals.
    Restore {
        /// DID, exact name, PeerId or fingerprint. ID prefixes need at least eight characters.
        #[arg(value_name = "DEVICE")]
        did: String,
        #[command(flatten)]
        output: Output,
    },
}

impl Circle {
    pub fn run(mut self) -> Result<()> {
        let workspace = match self.action {
            Action::Held => return self.selection.list(),
            Action::Retire => return self.selection.retire(true),
            Action::Resume => return self.selection.retire(false),
            Action::Init { .. } => self.selection.enroll(None, true)?,
            _ => Workspace::open(&self.selection.root()?, false)?,
        };
        let pass = self.passphrase_file.as_deref();
        ensure!(
            !self.delegated
                || matches!(
                    self.action,
                    Action::Admit { .. }
                        | Action::Renew { .. }
                        | Action::Revoke { .. }
                        | Action::Expiring(_)
                ),
            "--delegated applies to admit, renew, expiring and revoke"
        );
        if let Action::Init {
            name,
            device,
            subnet,
            addresses,
        } = self.action
        {
            return initialize(
                &workspace,
                name,
                device,
                subnet,
                addresses.addresses(self.selection.secondary())?,
                pass,
            );
        }
        if let Action::Grant(action) = self.action {
            return action.run(&workspace, self.selection.home()?, pass);
        }
        let (mut card, mut ledger, path) = workspace.load()?;
        if let Action::Rotate { compromised } = self.action {
            return super::rotation::rotate(&workspace, ledger, &path, pass, compromised);
        }
        if let Action::Expiring(batch) = self.action {
            return batch.run(&workspace, ledger, &path, pass, self.delegated);
        }
        if let Action::List { lapsed } = self.action {
            return list(&card, &ledger, path.try_exists()?, lapsed);
        }
        match &mut self.action {
            Action::Revoke { did } => {
                *did = super::target::resolve(
                    &ledger,
                    did,
                    Some(workspace.device.public().to_peer_id()),
                )?;
            }
            Action::Renew { did, .. } | Action::Restore { did, .. } => {
                *did = super::target::resolve(&ledger, did, None)?;
            }
            _ => {}
        }
        let key = if self.delegated {
            workspace.device.clone()
        } else {
            ensure!(path.try_exists()?, "this device has no owner key");
            let cipher = fs::read(&path)?;
            if let Action::Export { output } = self.action {
                output.configure(&mut card)?;
                return Bundle::owner(card, &cipher, &ledger)?
                    .stage(&output.out)?
                    .publish(false);
            }
            keys::unlock(&cipher, ledger.signer(), keys::passphrase(pass, false)?)?
        };
        let (raw, output) = match self.action {
            Action::Passphrase {
                new_passphrase_file,
            } => {
                let bytes = keys::encrypt(
                    &key,
                    keys::passphrase(new_passphrase_file.as_deref(), true)?,
                )?;
                return files::write(&path, &bytes, true);
            }
            Action::Revoke { did } => {
                ledger.revoke(issue::remove(&key, &ledger, &did)?)?;
                return files::save(&workspace.node, &ledger);
            }
            Action::Admit {
                did,
                restore,
                name,
                role,
                scope,
                ip,
                delegate_subnet,
                no_overlay,
                output,
            } => (
                issue::admit_with(
                    &key,
                    &ledger,
                    Terms {
                        scope,
                        delegate_subnet,
                        device: &did,
                        name: &name,
                        role,
                        prefix: if no_overlay { None } else { card.subnet()? },
                        ip,
                    },
                    restore,
                )?,
                output,
            ),
            Action::Renew {
                did,
                output,
                scope,
                ip,
            } => {
                let changes = Changes {
                    scope,
                    ip,
                    subnet: card.subnet()?,
                };
                (
                    issue::renew_with(&key, &ledger, &did, false, changes)?,
                    output,
                )
            }
            Action::Restore { did, output } => (issue::reissue(&key, &ledger, &did, true)?, output),
            _ => unreachable!(),
        };
        output.configure(&mut card)?;
        apply(&mut ledger, raw.clone())?;
        // Check that the bundle can be written before recording the new
        // authority. Release it only once the local record is durable.
        let bundle = Bundle::device(card, &raw, &ledger).stage(&output.out)?;
        files::save(&workspace.node, &ledger)?;
        bundle.publish(false)
    }
}

fn initialize(
    workspace: &Workspace,
    name: String,
    device: String,
    subnet: String,
    addresses: Vec<Multiaddr>,
    pass: Option<&Path>,
) -> Result<()> {
    ensure!(!workspace.node.try_exists()?, "workspace already enrolled");
    let key = Keypair::generate_ed25519();
    let card = Card {
        name,
        did: keys::did(&key)?,
        prefix: subnet,
        gates: vec![],
    };
    card.validate()?;
    let mut ledger = Ledger::new(card.did.clone());
    let raw = issue::admit(
        &key,
        &ledger,
        Terms {
            scope: None,
            delegate_subnet: None,
            device: &workspace.did()?,
            name: &device,
            role: Role::Device,
            prefix: card.subnet()?,
            ip: None,
        },
    )?;
    apply(&mut ledger, raw)?;
    let encrypted = keys::encrypt(&key, keys::passphrase(pass, true)?)?;
    workspace.install(&card, &ledger, &addresses, Some(&encrypted))?;
    println!(
        "Circle {} {}\nDevice {}",
        card.name,
        card.did,
        workspace.did()?
    );

    Ok(())
}

fn list(card: &Card, ledger: &Ledger, owner: bool, lapsed: bool) -> Result<()> {
    println!("Circle {} {} owner={}", card.name, card.did, owner);
    if ledger.signer() != ledger.root {
        println!("Signer {} handovers={}", ledger.signer(), ledger.keys.len());
    }
    let now = auth::now()?;
    let mut members: Vec<_> = if lapsed {
        ledger.lapsed(now).collect()
    } else {
        ledger.live(now).into_values().collect()
    };
    members.sort_by_key(|m| m.peer);
    for m in members {
        println!(
            "{} {} {} {} expires={} fingerprint={}",
            m.name.escape_default(),
            m.did,
            m.peer,
            m.tun.map(|ip| ip.to_string()).unwrap_or_default(),
            m.expires,
            m.fingerprint
        );
    }

    Ok(())
}
