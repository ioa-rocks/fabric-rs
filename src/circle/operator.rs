//! The operator signs locally and sends only the resulting admission to
//! the gate. Check the key against the displayed fingerprint before use.
use super::{
    apply,
    files::{self, Workspace},
    issue::{self, Role, Terms},
    keys,
};
use crate::{auth, control};
use anyhow::{Context, Result, ensure};
use clap::{Args, Subcommand};
use libp2p::PeerId;
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;
use std::{fs, net::Ipv4Addr, path::PathBuf};

#[derive(Args)]
pub struct Queue {
    #[command(flatten)]
    selection: super::selection::Selection,
    /// Remote gate PeerId. Omit to manage the local queue.
    #[arg(long)]
    gate: Option<PeerId>,
    #[command(subcommand)]
    action: Action,
}

#[derive(Subcommand)]
enum Action {
    /// List pending requests with their full fingerprints.
    List,
    /// Approve a fingerprint after verifying it with the device operator.
    Approve {
        fingerprint: String,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        #[arg(long, value_enum, default_value = "device")]
        role: Role,
        #[arg(long, conflicts_with = "no_overlay")]
        scope: Option<super::scope::Scope>,
        #[arg(long, conflicts_with = "ip")]
        no_overlay: bool,
        #[arg(long)]
        ip: Option<Ipv4Addr>,
    },
    Deny {
        fingerprint: String,
    },
}

#[derive(Serialize)]
struct Command<'a> {
    op: &'a str,
    fp: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    cert: Option<&'a ByteBuf>,
}

#[derive(Deserialize)]
struct ResultSet {
    #[serde(default)]
    err: String,
    #[serde(default)]
    pending: Vec<Pending>,
}

#[derive(Deserialize)]
struct Pending {
    fingerprint: String,
    device_pub: ByteBuf,
    status: String,
    name: String,
    #[serde(default)]
    circle: String,
}

impl Queue {
    async fn call(&self, op: &str, fp: &str, cert: Option<&ByteBuf>) -> Result<Vec<Pending>> {
        let mut bytes = vec![];
        ciborium::into_writer(&Command { op, fp, cert }, &mut bytes)?;
        let reply = control::queue(&self.selection.root()?, self.gate, bytes).await?;
        let result: ResultSet = auth::decode(&reply)?;
        ensure!(
            result.err.is_empty(),
            "gate refused: {}",
            result.err.escape_default()
        );
        Ok(result.pending)
    }

    pub async fn run(&self) -> Result<()> {
        let mut requests = self.call("list", "", None).await?;
        requests.retain(|p| p.status == "pending");
        for item in &requests {
            ensure!(
                item.device_pub.len() == 32
                    && item.fingerprint == auth::fingerprint(&item.device_pub),
                "invalid queue fingerprint"
            );
        }
        let fp = match &self.action {
            Action::List => {
                for item in requests {
                    println!(
                        "{} {} {}",
                        item.fingerprint,
                        item.name.escape_default(),
                        item.circle.escape_default()
                    );
                }
                return Ok(());
            }
            Action::Deny { fingerprint } | Action::Approve { fingerprint, .. } => fingerprint,
        };
        ensure!(!fp.is_empty(), "empty fingerprint");
        let mut matches = requests.iter().filter(|r| r.fingerprint.starts_with(fp));
        let item = matches.next().context("no matching pending request")?;
        ensure!(matches.next().is_none(), "ambiguous fingerprint prefix");
        let Action::Approve {
            passphrase_file,
            role,
            scope,
            ip,
            no_overlay,
            ..
        } = &self.action
        else {
            self.call("deny", &item.fingerprint, None).await?;
            return Ok(());
        };
        let workspace = Workspace::open(&self.selection.root()?, false)?;
        let (card, mut ledger, path) = workspace.load()?;
        ensure!(
            item.circle.is_empty() || item.circle == card.did,
            "request names another circle"
        );
        let did = keys::public_did(item.device_pub.as_ref().try_into()?);
        let cipher = fs::read(path).context("reading owner key")?;
        let key = keys::unlock(
            &cipher,
            ledger.signer(),
            keys::passphrase(passphrase_file.as_deref(), false)?,
        )?;
        let raw = issue::admit(
            &key,
            &ledger,
            Terms {
                scope: *scope,
                delegate_subnet: None,
                name: &item.name,
                device: &did,
                role: *role,
                ip: *ip,
                prefix: if *no_overlay { None } else { card.subnet()? },
            },
        )?;
        apply(&mut ledger, raw.clone())?;
        self.call("approve", &item.fingerprint, Some(&raw)).await?;
        files::save(&workspace.node, &ledger)?;
        println!("Approved {did}");
        Ok(())
    }
}
