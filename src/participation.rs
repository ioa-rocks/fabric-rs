//! Local ceilings on signed circle permissions. Stored only in the device's
//! node/config.json, never taken from peer snapshots or admission terms.
use anyhow::{Result, ensure};
use clap::ValueEnum;
use libp2p::PeerId;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Access {
    /// Ignore this bucket, including its metadata.
    Deny,
    /// Receive the catalog and object metadata only.
    Metadata,
    /// Also fetch files, without publishing edits or serving other devices.
    Pull,
    /// Permit normal two-way operation within the signed scope and local placement.
    #[default]
    Share,
}

impl Access {
    pub fn permits(self, verb: &str) -> bool {
        match verb {
            "sync" => self != Self::Deny,
            "blob" => matches!(self, Self::Pull | Self::Share),
            "write" => self == Self::Share,
            _ => false,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Rule {
    pub access: Access,
    /// None means any peer authorized by the circle. An empty list means nobody.
    pub peers: Option<BTreeSet<String>>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Participation {
    #[serde(default)]
    pub vault_default: Access,
    #[serde(default)]
    pub buckets: BTreeMap<String, Rule>,
    #[serde(default)]
    pub no_astral: bool,
    pub network: Option<String>,
    /// Reserved locally even while this circle is disabled.
    pub tun_slot: Option<u16>,
    pub tun_peers: Option<BTreeSet<String>>,
    pub dns_suffix: Option<String>,
}

impl Participation {
    pub fn validate(&self) -> Result<()> {
        for (id, rule) in &self.buckets {
            ensure!(
                id.len() == 64
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
                "expected a full lowercase bucket ID"
            );
            for peer in rule.peers.iter().flatten() {
                ensure!(
                    peer.parse::<PeerId>()?.to_string() == *peer,
                    "noncanonical PeerId"
                );
            }
        }
        Ok(())
    }

    pub fn access(&self, id: &str) -> Access {
        self.buckets
            .get(id)
            .map_or(self.vault_default, |r| r.access)
    }

    pub fn accepts(&self, id: &str, peer: PeerId) -> bool {
        self.access(id) != Access::Deny
            && self
                .buckets
                .get(id)
                .and_then(|r| r.peers.as_ref())
                .is_none_or(|peers| peers.contains(&peer.to_string()))
    }

    pub fn shares(&self, id: &str, peer: PeerId) -> bool {
        self.access(id) == Access::Share && self.accepts(id, peer)
    }
}
