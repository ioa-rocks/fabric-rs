//! Root grants and device sub-keys share issuance, inventory and by-ID
//! revocation. The inventory keeps public proof bytes and no worker seed.
pub(crate) mod delegate;
mod sharing;

use super::{
    files::{self, Workspace},
    issue, keys,
};
use crate::{
    astral::credential::{self, hex},
    auth,
    authority::{Assertion, Chain, Resource},
    mesh::ledger::Ledger,
};
use anyhow::{Context, Result, ensure};
use clap::{Args, Subcommand};
use libp2p::{Multiaddr, identity::Keypair};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;
use std::{
    fs,
    path::{Path, PathBuf},
};

#[derive(Subcommand)]
pub(super) enum Action {
    /// Sign the fixed voter list for a fresh experimental ordered board.
    Placement {
        #[arg(long)]
        subject: String,
        /// Three direct gate addresses ending in distinct PeerIds, in preference order.
        #[arg(long, required = true)]
        gate: Vec<Multiaddr>,
        /// Restrict the event kinds accepted by this board.
        #[arg(long, value_delimiter = ',')]
        accepts: Vec<String>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Initialize this host's ordered voter once. Restart to activate it.
    InstallPlacement { manifest: PathBuf },
    /// Sign a worker grant. The generated key file is the only copy of its seed.
    New(New),
    /// Sign a public resource grant to an Ed25519 key or another circle DID.
    #[command(visible_alias = "issue")]
    Share(sharing::Share),
    /// Check a public grant against this device's recipient identity.
    Verify(sharing::Verify),
    /// Show grants issued here, including those that have expired or been revoked.
    List,
    /// Revoke an issued grant by ID or unambiguous prefix.
    Revoke { id: String },
    /// Verify that a worker key can currently use a specific verb and subject.
    Check {
        key: PathBuf,
        #[arg(long)]
        subject: String,
        #[arg(long)]
        verb: String,
    },
}

#[derive(Args)]
pub(super) struct New {
    /// Sign under this device's admission instead of unlocking the owner key.
    #[arg(long)]
    device: bool,
    /// Comma-separated subject names or trailing-star patterns.
    #[arg(long, required = true, value_delimiter = ',')]
    res: Vec<String>,
    #[arg(long, value_delimiter = ',', default_value = "claim")]
    verbs: Vec<String>,
    /// Defaults to 30 days for device sub-keys and 90 for root grants.
    #[arg(long,value_parser=clap::value_parser!(u64).range(1..=400))]
    days: Option<u64>,
    #[arg(long, default_value = "")]
    label: String,
    #[arg(long)]
    gate: Vec<Multiaddr>,
    #[arg(long)]
    out: PathBuf,
}

#[derive(Serialize, Deserialize)]
struct Record {
    label: String,
    raw: ByteBuf,
}

fn subject(name: &str, pattern: bool) -> Result<()> {
    let valid = if pattern && name == "*" {
        true
    } else {
        let text = if pattern {
            name.strip_suffix('*').unwrap_or(name)
        } else {
            name
        };
        name.starts_with("subject:")
            && name.len() > 8
            && !text.contains('*')
            && !text.chars().any(char::is_control)
    };
    ensure!(
        valid,
        "expected subject:<name> or a trailing-star grant pattern"
    );
    Ok(())
}

impl New {
    fn issue(
        &self,
        ledger: &Ledger,
        device: &Keypair,
        signer: &Keypair,
        worker: &Keypair,
    ) -> Result<ByteBuf> {
        for name in &self.res {
            subject(name, true)?;
        }
        ensure!(
            !self.verbs.is_empty()
                && self
                    .verbs
                    .iter()
                    .all(|v| matches!(v.as_str(), "claim" | "publish" | "ack" | "read")),
            "supported worker verbs are claim, publish, ack and read"
        );
        let now = auth::now()?;
        let mut expires = now + self.days.unwrap_or(if self.device { 30 } else { 90 }) * 86400;
        let mut prf = vec![];
        if self.device {
            let peer = device.public().to_peer_id();
            let live = ledger.live(now);
            let member = live.get(&peer).context("device admission is inactive")?;
            expires = expires.min(member.expires);
            prf.push(ByteBuf::from(ledger.raw(&member.id)?));
        } else {
            prf = ledger.keys.proof();
        }
        issue::sign(
            signer,
            Assertion {
                v: 2,
                aud: keys::did(worker)?,
                del: 0,
                exp: expires,
                iat: now,
                iss: keys::did(signer)?,
                nbf: now,
                prf,
                res: self
                    .res
                    .iter()
                    .map(|name| Resource {
                        sub: ledger.root.clone(),
                        kind: "subject".into(),
                        name: name.clone(),
                    })
                    .collect(),
                sub: ledger.root.clone(),
                typ: "assert".into(),
                acks: vec![],
                meta: None,
                nonce: issue::nonce()?,
                verbs: self.verbs.clone(),
            },
        )
    }
}

impl Action {
    pub(super) fn run(self, workspace: &Workspace, home: &Path, pass: Option<&Path>) -> Result<()> {
        let (mut card, mut ledger, path) = workspace.load()?;
        let path = path.as_path();
        let inventory = workspace.node.join("grants.cbor");
        let records: Vec<Record> = if inventory.try_exists()? {
            auth::decode(&fs::read(&inventory)?)?
        } else {
            vec![]
        };
        match self {
            Self::Placement {
                subject: name,
                gate,
                accepts,
                out,
            } => {
                subject(&name, false)?;
                ensure!(
                    ledger.root == ledger.signer(),
                    "placement requires the original circle signer"
                );
                let placement =
                    crate::astral::placement::Manifest::new(&ledger, name, gate, accepts)?;
                let key = keys::owner(path, ledger.signer(), pass)?;
                let raw = issue::sign(&key, &placement)?;
                files::write(&out, &raw, false)?;
                println!("{}", placement.journal);
            }
            Self::InstallPlacement { manifest } => {
                let raw = crate::astral::placement::read(&manifest)?;
                crate::astral::placement::install(
                    &workspace.root.join("store/astral"),
                    &ledger,
                    &workspace.device,
                    &raw,
                )?;
            }
            Self::Verify(request) => request.run(home, workspace, &ledger)?,
            Self::Share(request) => {
                let raw = request.issue(&ledger, path, pass)?;
                let proof = Chain::verify_with(&raw, &ledger.root, &ledger.keys)?;
                ensure!(!ledger.invalidated(&proof), "grant already revoked");
                let staged = files::StagedFile::new(&request.out, &raw)?;
                publish(
                    &inventory,
                    records,
                    staged,
                    Record {
                        label: request.label,
                        raw,
                    },
                    &proof,
                )?;
            }
            Self::New(request) => {
                ensure!(!request.out.try_exists()?, "output already exists");
                if !request.gate.is_empty() {
                    card.gates = request.gate.iter().map(ToString::to_string).collect();
                    card.validate()?;
                }
                let signer = if request.device {
                    workspace.device.clone()
                } else {
                    keys::owner(path, ledger.signer(), pass)?
                };
                let worker = Keypair::generate_ed25519();
                let raw = request.issue(&ledger, &workspace.device, &signer, &worker)?;
                let proof = Chain::verify(&raw, &card.did)?;
                let leaf = proof.leaf();
                for name in &request.res {
                    for verb in &request.verbs {
                        ledger.authorize(
                            &proof,
                            &leaf.terms.aud,
                            "subject",
                            name,
                            verb,
                            auth::now()?,
                        )?;
                    }
                }
                let secret = credential::encode(worker, &proof, &raw, card.gates, &request.label)?;
                let staged = files::StagedFile::new(&request.out, &secret)?;
                publish(
                    &inventory,
                    records,
                    staged,
                    Record {
                        label: request.label,
                        raw,
                    },
                    &proof,
                )?;
            }
            Self::List => list(&ledger, &records)?,
            Self::Revoke { id } => {
                ensure!(
                    id.len() >= 8 && id.bytes().all(|b| b.is_ascii_hexdigit()),
                    "specify at least eight hex digits"
                );
                let (record, chain) = find(&records, &card.did, &id.to_ascii_lowercase())?;
                if ledger.invalidated(&chain) {
                    return Ok(());
                }
                let signer = if chain.links.len() == 1 {
                    keys::owner(path, ledger.signer(), pass)?
                } else {
                    workspace.device.clone()
                };
                ledger.revoke(issue::revoke_id(&signer, &ledger, &record.raw)?)?;
                ensure!(ledger.invalidated(&chain), "revocation did not match grant");
                files::save(&workspace.node, &ledger)?;
            }
            Self::Check {
                key,
                subject: name,
                verb,
            } => {
                subject(&name, false)?;
                let (key, proof) = credential::load(&key, &card.did)?;
                ledger.authorize(
                    &proof,
                    &keys::did(&key)?,
                    "subject",
                    &name,
                    &verb,
                    auth::now()?,
                )?;
                println!("Allowed {}", hex(&proof.leaf().id));
            }
        }
        Ok(())
    }
}

fn publish(
    inventory: &Path,
    mut records: Vec<Record>,
    staged: files::StagedFile,
    record: Record,
    proof: &Chain,
) -> Result<()> {
    records.push(record);
    let mut bytes = vec![];
    ciborium::into_writer(&records, &mut bytes)?;
    files::write(inventory, &bytes, true)?;
    staged.publish(false)?;
    let leaf = proof.leaf();
    println!(
        "{} {} expires={}",
        hex(&leaf.id),
        leaf.terms.aud,
        proof.expires
    );
    Ok(())
}

fn find<'a>(records: &'a [Record], root: &str, prefix: &str) -> Result<(&'a Record, Chain)> {
    let mut found = None;
    for record in records {
        let proof = Chain::verify(&record.raw, root)?;
        if hex(&proof.leaf().id).starts_with(prefix) {
            ensure!(found.is_none(), "ambiguous grant prefix");
            found = Some((record, proof));
        }
    }
    found.context("unknown grant ID")
}

fn list(ledger: &Ledger, records: &[Record]) -> Result<()> {
    let now = auth::now()?;
    for record in records {
        let proof = Chain::verify(&record.raw, &ledger.root)?;
        let leaf = proof.leaf();
        let status = if ledger.invalidated(&proof) {
            "revoked"
        } else if !proof.current(now) {
            "inactive"
        } else {
            "issued"
        };
        let names = leaf
            .terms
            .res
            .iter()
            .map(|r| match r.kind.as_str() {
                "bucket" => format!("bucket:{}", r.name),
                _ => r.name.clone(),
            })
            .collect::<Vec<_>>()
            .join(",");
        println!(
            "{} {status} {} {} expires={} to={} {}",
            hex(&leaf.id),
            leaf.terms.verbs.join(","),
            names.escape_default(),
            proof.expires,
            leaf.terms.aud,
            record.label.escape_default()
        );
    }
    Ok(())
}
