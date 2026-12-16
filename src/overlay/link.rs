//! Interface and DNS choices come from local configuration, never the
//! remotely signed circle name. A secondary must opt into an exact subnet.
use crate::state::State;
use anyhow::{Result, ensure};
use ipnet::Ipv4Net;
use libp2p::PeerId;
use std::{
    collections::{BTreeMap, HashSet},
    net::Ipv4Addr,
    path::PathBuf,
};

struct Secondary {
    did: String,
    reservations: PathBuf,
    home: Option<Ipv4Net>,
}

pub(crate) struct Link {
    secondary: Option<Secondary>,
    pub name: String,
    pub suffix: String,
    pub network: Option<Ipv4Net>,
    pub peers: Option<HashSet<PeerId>>,
}

impl Link {
    pub fn configured(state: &State, label: Option<&str>) -> Result<Option<Self>> {
        let policy = &state.participation;
        let network = policy
            .network
            .as_deref()
            .map(str::parse::<Ipv4Net>)
            .transpose()?;
        if let Some(net) = network {
            ensure!(
                net == net.trunc() && (1..=30).contains(&net.prefix_len()),
                "expected a network address and /1 to /30 prefix"
            );
        }
        let peers = policy
            .tun_peers
            .as_ref()
            .map(|peers| peers.iter().map(|p| p.parse()).collect::<Result<_, _>>())
            .transpose()?;
        if let Some(suffix) = &policy.dns_suffix {
            validate_suffix(suffix, label.is_none())?;
        }
        if state.tun == "off" || (label.is_some() && state.tun != "on") {
            return Ok(None);
        }
        ensure!(
            label.is_none() || network.is_some(),
            "enable a secondary TUN with --network and the exact circle subnet"
        );
        let slot = if label.is_some() {
            policy.tun_slot.filter(|n| *n > 0).ok_or_else(|| {
                anyhow::anyhow!("use config set --tun on to allocate a secondary interface")
            })?
        } else {
            policy.tun_slot.unwrap_or(0)
        };
        let suffix = policy
            .dns_suffix
            .as_deref()
            .or(label)
            .unwrap_or("fabric")
            .to_ascii_lowercase();
        if state.dns != "off" {
            validate_suffix(&suffix, label.is_none())?;
        }
        Ok(Some(Self {
            secondary: None,
            name: format!("fabric{slot}"),
            suffix,
            network,
            peers,
        }))
    }

    pub fn secondary(&mut self, did: String, store: &std::path::Path, home: Option<Ipv4Net>) {
        self.secondary = Some(Secondary {
            did,
            reservations: store.join("overlay-networks.json"),
            home,
        });
    }

    pub fn open_network<T>(
        &self,
        address: Ipv4Net,
        open: impl FnOnce(Ipv4Net) -> Result<T>,
    ) -> Result<(Ipv4Net, T)> {
        if let Some(expected) = self.network {
            ensure!(
                expected == address.trunc(),
                "assigned subnet differs from local pin {expected}"
            );
        }
        let routes = routes(&std::fs::read_to_string("/proc/net/route")?)?;
        if let Some(secondary) = &self.secondary {
            return secondary.allocate(address, routes, open);
        }
        ensure!(
            free(address.trunc(), &routes),
            "{} overlaps an existing IPv4 route",
            address.trunc()
        );
        Ok((address, open(address)?))
    }
}

fn free(net: Ipv4Net, taken: &[Ipv4Net]) -> bool {
    !taken
        .iter()
        .any(|other| other.contains(&net) || net.contains(other))
}

impl Secondary {
    // Synchronous under the device lock. Reserve only after a successful
    // open and before handing the interface to either the bridge or DNS.
    fn allocate<T>(
        &self,
        address: Ipv4Net,
        mut taken: Vec<Ipv4Net>,
        open: impl FnOnce(Ipv4Net) -> Result<T>,
    ) -> Result<(Ipv4Net, T)> {
        let mut saved: BTreeMap<String, String> = if self.reservations.try_exists()? {
            serde_json::from_slice(&std::fs::read(&self.reservations)?)?
        } else {
            BTreeMap::new()
        };
        let previous = saved
            .remove(&self.did)
            .map(|s| s.parse::<Ipv4Net>())
            .transpose()?;
        taken.extend(self.home);
        for other in saved.values() {
            taken.push(other.parse()?);
        }
        let signed = address.trunc();
        let pool: Ipv4Net = "100.64.0.0/10".parse()?;
        let prefix = signed.prefix_len();
        let network = if let Some(net) = previous
            && net.prefix_len() == prefix
            && net == net.trunc()
            && (net == signed || pool.contains(&net))
            && free(net, &taken)
        {
            net
        } else if free(signed, &taken) {
            signed
        } else {
            pool.subnets(prefix)?
                .find(|net| free(*net, &taken))
                .ok_or_else(|| anyhow::anyhow!("no free /{prefix} in {pool} for {signed}"))?
        };
        let local = Ipv4Net::new(super::translate::mapped(address.addr(), network), prefix)?;
        let device = open(local)?;
        if previous != Some(network) {
            saved.insert(self.did.clone(), network.to_string());
            crate::circle::write_atomic(
                &self.reservations,
                &serde_json::to_vec_pretty(&saved)?,
                true,
            )?;
        }
        Ok((local, device))
    }
}

fn validate_suffix(s: &str, home: bool) -> Result<()> {
    ensure!(
        (1..=63).contains(&s.len())
            && !s.starts_with('-')
            && !s.ends_with('-')
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && s.bytes().any(|b| b.is_ascii_lowercase())
            && !matches!(s, "local" | "localhost" | "arpa")
            && (home || s != "fabric"),
        "choose a distinct single local DNS label with --dns-suffix"
    );
    Ok(())
}

fn routes(table: &str) -> Result<Vec<Ipv4Net>> {
    let mut routes = Vec::new();
    for line in table.lines().skip(1) {
        let fields: Vec<_> = line.split_whitespace().collect();
        ensure!(fields.len() >= 8, "invalid IPv4 route");
        let parse = |field| u32::from_str_radix(field, 16).map(u32::from_be);
        let mask = parse(fields[7])?;
        if mask == 0 {
            continue;
        }
        let route = Ipv4Net::new(Ipv4Addr::from(parse(fields[1])?), mask.leading_ones() as u8)?;
        ensure!(
            u32::from(route.netmask()) == mask,
            "invalid IPv4 route mask"
        );
        routes.push(route.trunc());
    }
    Ok(routes)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn secondary_requires_local_opt_in_and_an_exact_network() {
        let mut state: State =
            serde_json::from_str(r#"{"namespace_did":"test","listen_addrs":[]}"#).unwrap();
        let home = Link::configured(&state, None).unwrap().unwrap();
        assert_eq!(home.name, "fabric0");
        assert_eq!(home.suffix, "fabric");
        state.participation.tun_slot = Some(1);
        let alternate = Link::configured(&state, None).unwrap().unwrap();
        assert_eq!(alternate.name, "fabric1");
        state.participation.tun_slot = None;
        let label = Some("labnet");
        assert!(Link::configured(&state, label).unwrap().is_none());
        state.tun = "on".into();
        assert!(Link::configured(&state, label).is_err());
        state.participation.network = Some("100.65.0.0/24".into());
        state.participation.tun_slot = Some(2);
        let link = Link::configured(&state, label).unwrap().unwrap();
        assert_eq!(link.name, "fabric2");
        assert_eq!(link.suffix, "labnet");
        assert!(
            link.open_network("100.65.0.3/16".parse().unwrap(), Ok)
                .is_err()
        );
        assert!(
            link.open_network("100.64.0.3/24".parse().unwrap(), Ok)
                .is_err()
        );
    }

    #[test]
    fn allocation_is_sticky_and_preserves_the_host_bits() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let circle = |name: &str| Secondary {
            did: name.to_owned(),
            reservations: dir.path().join("overlay-networks.json"),
            home: Some("100.64.0.0/24".parse().unwrap()),
        };
        let signed = "100.64.0.3/24".parse()?;
        let assign = |name: &str, ip, taken| -> Result<String> {
            Ok(circle(name).allocate(ip, taken, Ok)?.0.to_string())
        };
        assert!(
            circle("failed")
                .allocate(signed, vec![], |_| -> Result<()> {
                    anyhow::bail!("TUN unavailable")
                })
                .is_err()
        );
        assert!(!circle("failed").reservations.exists());
        assert_eq!(assign("alice", signed, vec![])?, "100.64.1.3/24");
        let taken = vec!["100.64.2.128/25".parse()?];
        assert_eq!(assign("team", signed, taken)?, "100.64.3.3/24");
        assert_eq!(assign("team", signed, vec![])?, "100.64.3.3/24");
        assert_eq!(
            assign("alice", "100.64.0.4/24".parse()?, vec![])?,
            "100.64.1.4/24"
        );
        assert_eq!(
            assign("third", "100.64.0.137/25".parse()?, vec![])?,
            "100.64.2.9/25"
        );
        assert_eq!(
            assign("free", "100.65.0.3/24".parse()?, vec![])?,
            "100.65.0.3/24"
        );
        assert!(assign("none", signed, vec!["100.64.0.0/10".parse()?]).is_err());
        assert_eq!(
            assign("alice", signed, vec!["100.64.1.0/24".parse()?])?,
            "100.64.4.3/24"
        );
        Ok(())
    }

    #[test]
    fn route_conflicts_and_suffixes() {
        let table = format!(
            "header\neth0 0 0 0 0 0 0 0\nfabric0 {:08X} 0 0 0 0 0 {:08X}",
            u32::from(Ipv4Addr::new(100, 64, 0, 0)).to_be(),
            0xffffff00_u32.to_be()
        );
        for cidr in ["100.64.0.0/24", "100.64.0.0/16", "100.64.0.128/25"] {
            assert!(!free(cidr.parse().unwrap(), &routes(&table).unwrap()));
        }
        assert!(free(
            "100.64.1.0/24".parse().unwrap(),
            &routes(&table).unwrap()
        ));
        for bad in ["", ".", "local", "a.b", "-a", "a-", "fabric", "~.", "123"] {
            assert!(validate_suffix(bad, false).is_err());
        }
        validate_suffix("labnet", false).unwrap();
    }
}
