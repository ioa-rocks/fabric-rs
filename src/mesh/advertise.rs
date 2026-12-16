//! Only publish underlay endpoints. In particular, dialing an overlay as a
//! transport for itself would recursively encapsulate the traffic.
use crate::gate::direct_ip;
use libp2p::Multiaddr;
use std::{collections::HashSet, net::IpAddr};

fn excluded(name: &str) -> bool {
    name == "docker0"
        || name
            .strip_prefix("fabric")
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        || name.starts_with("veth")
        || name
            .strip_prefix("br-")
            .is_some_and(|tail| !tail.is_empty() && tail.bytes().all(|c| c.is_ascii_hexdigit()))
}

fn local_only(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => a.is_link_local(),
        IpAddr::V6(a) => a.is_unicast_link_local(),
    }
}

pub(super) fn filter(addrs: &mut Vec<Multiaddr>, overlay: Option<ipnet::Ipv4Net>) {
    let private: HashSet<_> = getifaddrs::getifaddrs()
        .into_iter()
        .flatten()
        .filter(|i| excluded(&i.name))
        .filter_map(|i| i.address.ip_addr())
        .collect();
    addrs.retain(|a| {
        direct_ip(a).is_none_or(|ip| {
            !private.contains(&ip)
                && !local_only(ip)
                && !matches!((ip, overlay), (IpAddr::V4(addr), Some(net)) if net.contains(&addr))
        })
    });
    // Preserve loopback-only nodes, including isolated interop tests.
    if addrs
        .iter()
        .filter_map(direct_ip)
        .any(|ip| !ip.is_loopback())
    {
        addrs.retain(|a| !direct_ip(a).is_some_and(|ip| ip.is_loopback()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exclude_overlay_and_containers_without_dropping_lan_bridges() {
        assert!(excluded("fabric0") && excluded("br-123abc") && excluded("veth0"));
        assert!(!excluded("br-lan"));
        assert!(excluded("fabric1") && excluded("fabric12"));
        let mut addrs = vec!["/ip4/127.0.0.1/tcp/4517".parse().unwrap()];
        let network = Some("100.64.0.1/24".parse().unwrap());
        filter(&mut addrs, network);
        assert_eq!(addrs.len(), 1);
        addrs.extend(
            [
                "/ip4/100.64.0.1/tcp/4517",
                "/ip6/fe80::abc/tcp/4517",
                "/ip4/192.0.2.1/tcp/4517",
            ]
            .map(|s| s.parse::<Multiaddr>().unwrap()),
        );
        filter(&mut addrs, network);
        assert_eq!(addrs.len(), 1);
        assert_eq!(addrs[0].to_string(), "/ip4/192.0.2.1/tcp/4517");
    }
}
