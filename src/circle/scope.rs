//! Translate the CLI's protocol families into explicit signed verbs.
//! Membership is always present, including a mesh-only admission.
use super::allocation;
use crate::{
    auth::Member,
    authority::{Assertion, Meta},
    mesh::ledger::Ledger,
};
use anyhow::{Context, Result, bail, ensure};
use ipnet::Ipv4Net;
use std::{net::Ipv4Addr, str::FromStr};

const ASTRAL: [&str; 5] = ["host", "publish", "claim", "ack", "read"];
const VAULT: [&str; 3] = ["sync", "write", "blob"];

#[derive(Clone, Copy, Default)]
pub(super) struct Scope {
    pub tun: bool,
    vault: bool,
    astral: bool,
}

impl FromStr for Scope {
    type Err = anyhow::Error;
    fn from_str(text: &str) -> Result<Self> {
        let mut scope = Self::default();
        for item in text.split(',').map(str::trim) {
            match item {
                "mesh" => {}
                "tun" => scope.tun = true,
                "vault" => scope.vault = true,
                "astral" => scope.astral = true,
                "full" => scope = Self::all(true),
                _ => bail!("expected mesh, tun, vault, astral or full"),
            }
        }
        Ok(scope)
    }
}

impl Scope {
    pub fn all(tun: bool) -> Self {
        Self {
            tun,
            vault: true,
            astral: true,
        }
    }

    pub fn verbs(self, admin: bool) -> Vec<String> {
        let mut verbs = vec!["member"];
        if admin {
            verbs.extend(["admin", "terminate"]);
        }
        if self.astral {
            verbs.extend(ASTRAL);
        }
        if self.vault {
            verbs.extend(VAULT);
        }
        if self.tun {
            verbs.push("tun");
        }
        verbs.into_iter().map(String::from).collect()
    }
}

#[derive(Default)]
pub(super) struct Changes {
    pub scope: Option<Scope>,
    pub ip: Option<Ipv4Addr>,
    pub subnet: Option<Ipv4Net>,
}

impl Changes {
    pub fn update(
        &self,
        terms: &mut Assertion,
        ledger: &Ledger,
        admin: Option<&Member>,
    ) -> Result<()> {
        if self.scope.is_none() && self.ip.is_none() {
            return Ok(());
        }
        if let Some(scope) = self.scope {
            terms.verbs = scope.verbs(terms.permits("admin"));
        }
        if !terms.permits("tun") {
            ensure!(self.ip.is_none(), "IP requires tun scope");
            if let Some(meta) = &mut terms.meta {
                meta.ip.clear();
                meta.prefix.clear();
            }
            return Ok(());
        }
        let net = self.subnet.context("tun scope requires a circle subnet")?;
        let pool = admin
            .map(|a| allocation::range(a).context("no delegated subnet"))
            .transpose()?;
        let meta = terms.meta.get_or_insert_with(Meta::default);
        if let Ok(old) = meta.ip.parse::<Ipv4Net>()
            && self.ip.is_none_or(|ip| old.addr() == ip)
            && old.trunc() == net
        {
            return Ok(());
        }
        meta.ip = allocation::assign(net, ledger, self.ip, pool, None)?;
        Ok(())
    }
}
