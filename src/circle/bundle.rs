//! Compatible JSON device and owner bundles. Only explicit owner exports
//! include the encrypted key and a signed roster for address allocation.
use super::{
    Card, files,
    issue::{self, Role, Terms},
    keys,
};
use crate::{auth, mesh::ledger::Ledger};
use anyhow::{Context, Result, ensure};
use base64::{Engine, prelude::BASE64_STANDARD as B64};
use libp2p::Multiaddr;
use serde::{Deserialize, Serialize};
use std::{fs, path::Path};

#[derive(Serialize, Deserialize)]
pub(super) struct Bundle {
    pub config: Card,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    attestation: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    roster: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    handovers: Option<Vec<String>>,
}

impl Bundle {
    fn history(ledger: &Ledger) -> Option<Vec<String>> {
        let steps = ledger.keys.records();
        (!steps.is_empty()).then(|| steps.into_iter().map(|raw| B64.encode(raw)).collect())
    }

    pub fn device(config: Card, raw: &[u8], ledger: &Ledger) -> Self {
        Self {
            config,
            key: String::new(),
            attestation: B64.encode(raw),
            roster: String::new(),
            handovers: Self::history(ledger),
        }
    }

    pub fn owner(config: Card, key: &[u8], ledger: &Ledger) -> Result<Self> {
        let mut raw = vec![];
        ciborium::into_writer(&ledger.export(), &mut raw)?;
        Ok(Self {
            config,
            key: B64.encode(key),
            attestation: String::new(),
            roster: B64.encode(raw),
            handovers: Self::history(ledger),
        })
    }

    pub fn stage(&self, path: &Path) -> Result<files::StagedFile> {
        self.config.validate()?;
        files::StagedFile::new(path, &serde_json::to_vec_pretty(self)?)
    }

    pub fn read(path: &Path) -> Result<Self> {
        ensure!(
            path.metadata()?.len() <= 2 * 1024 * 1024,
            "bundle too large"
        );
        let bundle: Self = serde_json::from_slice(&fs::read(path)?)?;
        bundle.config.validate()?;
        ensure!(
            bundle.attestation.is_empty() != bundle.key.is_empty(),
            "expected one device admission or owner key"
        );
        Ok(bundle)
    }

    pub fn install(
        self,
        workspace: &files::Workspace,
        listen: &[Multiaddr],
        owner_name: Option<&str>,
        pass: Option<&Path>,
    ) -> Result<()> {
        let enrolled = workspace.node.try_exists()?;
        let mut ledger = if enrolled {
            let (card, existing, _) = workspace.load()?;
            ensure!(card.did == self.config.did, "wrong circle");
            if owner_name.is_some() {
                ensure!(
                    card.subnet()? == self.config.subnet()?,
                    "different circle subnet"
                );
            }
            existing
        } else {
            Ledger::new(self.config.did.clone())
        };
        for step in self.handovers.unwrap_or_default() {
            ledger.advance(&B64.decode(step)?.into())?;
        }
        let mut cipher = None;
        let raw = if let Some(name) = owner_name {
            ensure!(!self.key.is_empty(), "expected an owner bundle");
            let encrypted = B64.decode(&self.key)?;

            if !self.roster.is_empty() {
                ledger.load(auth::decode(&B64.decode(&self.roster)?)?)?;
                ledger.prune(auth::now()?);
            } else {
                ensure!(
                    self.config.prefix.is_empty(),
                    "owner bundle lacks address allocation history"
                );
            }
            let key = keys::unlock(&encrypted, ledger.signer(), keys::passphrase(pass, false)?)?;
            cipher = Some(encrypted);
            let local = workspace.device.public().to_peer_id();
            if ledger.known(local) {
                let live = ledger.live(auth::now()?);
                let me = live
                    .get(&local)
                    .context("restore this device before importing an owner key")?;
                ensure!(me.name == name, "owner device name mismatch");
                issue::reissue(&key, &ledger, &workspace.did()?, false)?
            } else {
                issue::admit(
                    &key,
                    &ledger,
                    Terms {
                        scope: None,
                        delegate_subnet: None,
                        device: &workspace.did()?,
                        name,
                        role: Role::Device,
                        prefix: self.config.subnet()?,
                        ip: None,
                    },
                )?
            }
        } else {
            ensure!(
                self.key.is_empty() && self.roster.is_empty(),
                "owner import requires --owner-name"
            );
            B64.decode(&self.attestation)?.into()
        };
        let member = ledger.admission(&raw)?;
        ensure!(
            member.peer == workspace.device.public().to_peer_id(),
            "bundle for another device"
        );
        if let Some(ip) = member.tun {
            ensure!(
                self.config.subnet()?.context("missing circle subnet")? == ip.trunc(),
                "address outside circle subnet"
            );
        }
        super::apply(&mut ledger, raw)?;
        if enrolled {
            if let Some(encrypted) = cipher {
                // Keep the device key, listeners, pins and application
                // stores. A stale export cannot replace a newer key.
                let dir = workspace.node.join("circles").join(&ledger.name);
                let path = super::rotation::container(&dir, &ledger);
                if path.try_exists()? {
                    ensure!(fs::read(&path)? == encrypted, "owner key already installed");
                } else {
                    files::write(&path, &encrypted, false)?;
                }
            }
            files::save(&workspace.node, &ledger)
        } else {
            workspace.install(&self.config, &ledger, listen, cipher.as_deref())
        }
    }
}
