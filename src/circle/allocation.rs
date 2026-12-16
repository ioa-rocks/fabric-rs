//! Allocation is local to a roster. Keep delegated ranges out of the
//! owner's pool even when the administrator is temporarily offline.
use crate::{auth::Member, mesh::ledger::Ledger};
use anyhow::{Context, Result, ensure};
use ipnet::Ipv4Net;
use std::{collections::HashSet, net::Ipv4Addr};

pub(super) fn range(m: &Member) -> Option<Ipv4Net> {
    m.chain.leaf().terms.meta.as_ref()?.prefix.parse().ok()
}

pub(super) fn assign(
    subnet: Ipv4Net,
    ledger: &Ledger,
    request: Option<Ipv4Addr>,
    pool: Option<Ipv4Net>,
    reserve: Option<Ipv4Net>,
) -> Result<String> {
    let used: HashSet<_> = ledger
        .history()
        .filter_map(|m| m.tun.map(|ip| ip.addr()))
        .collect();
    let mut reserved: Vec<_> = ledger.history().filter_map(range).collect();
    if let Some(new) = reserve {
        ensure!(
            new == new.trunc() && new.prefix_len() <= 30 && subnet.contains(&new),
            "expected a usable subnet inside the circle"
        );
        ensure!(
            !used.iter().any(|ip| new.contains(ip))
                && !reserved
                    .iter()
                    .any(|other| other.contains(&new) || new.contains(other)),
            "delegated range overlaps an existing assignment"
        );
        reserved.push(new);
    }
    let available = pool.unwrap_or(subnet);
    ensure!(
        subnet.contains(&available) && available.prefix_len() <= 30,
        "invalid allocation pool"
    );
    let free = |ip: &Ipv4Addr| {
        !used.contains(ip)
            && !reserved
                .iter()
                .any(|net| Some(*net) != pool && net.contains(ip))
    };
    let ip = if let Some(ip) = request {
        ensure!(
            available.contains(&ip) && ip != available.network() && ip != available.broadcast(),
            "address outside usable subnet"
        );
        ensure!(free(&ip), "address already assigned or reserved");
        ip
    } else {
        available.hosts().find(free).context("subnet exhausted")?
    };
    // The delegated range limits allocation. Every device still routes
    // the full circle subnet over its interface.
    Ok(format!("{ip}/{}", subnet.prefix_len()))
}
