//! Batch renewals publish a single local ledger replacement. Limit
//! selection to live entries signed by this issuer. Never resurrect
//! expired or withdrawn credentials during a maintenance run.
use super::{
    apply,
    files::{self, Workspace},
    issue, keys,
};
use crate::{auth, mesh::ledger::Ledger};
use anyhow::Result;
use clap::Args;
use std::{fs, path::Path};

#[derive(Args)]
pub(super) struct Expiring {
    /// Report entries due within this many days. Defaults to past half-life.
    #[arg(long,value_parser=clap::value_parser!(u64).range(1..=400))]
    days: Option<u64>,
    /// Renew the selected entries and propagate them through mesh sync.
    #[arg(long)]
    renew: bool,
}

impl Expiring {
    pub fn run(
        self,
        workspace: &Workspace,
        mut ledger: Ledger,
        path: &Path,
        pass: Option<&Path>,
        delegated: bool,
    ) -> Result<()> {
        let now = auth::now()?;
        let issuer = workspace.did()?;
        let mut due = ledger
            .live(now)
            .into_values()
            .filter(|m| {
                if delegated {
                    m.chain.links.len() > 1 && m.chain.leaf().terms.iss == issuer
                } else {
                    m.chain.links.len() == 1
                }
            })
            .filter(|m| match self.days {
                Some(days) => m.expires - now <= days * 86400,
                None => now >= m.starts + (m.expires - m.starts) / 2,
            })
            .collect::<Vec<_>>();
        due.sort_by_key(|m| (m.expires, m.peer));
        for m in &due {
            println!(
                "{} {} expires={}",
                m.name.escape_default(),
                m.did,
                m.expires
            );
        }
        if !self.renew || due.is_empty() {
            return Ok(());
        }
        let key = if delegated {
            workspace.device.clone()
        } else {
            let cipher = fs::read(path)?;
            keys::unlock(&cipher, ledger.signer(), keys::passphrase(pass, false)?)?
        };
        let targets = due.into_iter().map(|m| m.did.clone()).collect::<Vec<_>>();
        for did in &targets {
            let raw = issue::reissue(&key, &ledger, did, false)?;
            apply(&mut ledger, raw)?;
        }
        files::save(&workspace.node, &ledger)?;
        println!("Renewed {} admissions", targets.len());
        Ok(())
    }
}
