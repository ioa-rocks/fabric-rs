//! Expand operator announcements using the configured transport ports. Keep
//! the DNS addresses in the signed record across resolver outages.
use crate::{autorelay, circle::bootstrap::hostname};
use anyhow::{Result, ensure};
use futures::{
    StreamExt,
    stream::{self, BoxStream},
};
use libp2p::{Multiaddr, multiaddr::Protocol};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    time::Duration,
};
use tokio::{
    net::lookup_host,
    time::{self, MissedTickBehavior},
};

const REFRESH: Duration = Duration::from_secs(300);
const TIMEOUT: Duration = Duration::from_secs(5);

fn dns_name(addr: &Multiaddr) -> Option<String> {
    match addr.iter().next()? {
        Protocol::Dns(name) | Protocol::Dns4(name) | Protocol::Dns6(name) => {
            Some(name.into_owned())
        }
        _ => None,
    }
}

pub(crate) fn expand(entries: &[String], listen: &[String]) -> Result<Vec<Multiaddr>> {
    let mut out = BTreeSet::new();
    for entry in entries {
        if entry.starts_with('/') {
            let addr = entry.parse()?;
            if let Some(name) = dns_name(&addr) {
                hostname(&name)?;
                ensure!(
                    autorelay::has_transport(&addr),
                    "invalid announcement {entry}"
                );
            } else {
                ensure!(autorelay::is_direct(&addr), "invalid announcement {entry}");
            }
            out.insert(addr);
            continue;
        }
        enum Host<'a> {
            Literal(IpAddr),
            Name(&'a str),
        }
        let host = match entry.parse::<IpAddr>() {
            Ok(ip) => Host::Literal(ip),
            Err(_) => Host::Name(hostname(entry)?),
        };
        let mut matched = false;
        for text in listen {
            let listener: Multiaddr = text.parse()?;
            if !autorelay::has_transport(&listener) {
                continue;
            }
            let replacement = match (listener.iter().next(), &host) {
                (Some(Protocol::Ip4(_)), Host::Literal(IpAddr::V4(a))) => Protocol::Ip4(*a),
                (Some(Protocol::Ip6(_)), Host::Literal(IpAddr::V6(a))) => Protocol::Ip6(*a),
                (Some(Protocol::Ip4(_)), Host::Name(name)) => {
                    Protocol::Dns4(name.to_string().into())
                }
                (Some(Protocol::Ip6(_)), Host::Name(name)) => {
                    Protocol::Dns6(name.to_string().into())
                }
                _ => continue,
            };
            let addr = listener
                .replace(0, |_| Some(replacement))
                .expect("listener has IP");
            ensure!(
                matches!(host, Host::Name(_)) || autorelay::is_direct(&addr),
                "invalid announcement {entry}"
            );
            out.insert(addr);
            matched = true;
        }
        ensure!(
            matched,
            "no matching listener with a fixed port for {entry}"
        );
    }
    Ok(out.into_iter().collect())
}

fn expanded(base: &[Multiaddr], ips: &BTreeMap<String, Vec<IpAddr>>) -> Vec<Multiaddr> {
    let mut out = BTreeSet::from_iter(base.iter().cloned());
    for addr in base {
        let Some(name) = dns_name(addr) else { continue };
        for ip in ips.get(&name).into_iter().flatten() {
            let literal = addr.replace(0, |first| match (first, ip) {
                (Protocol::Dns(_) | Protocol::Dns4(_), IpAddr::V4(a)) => Some(Protocol::Ip4(*a)),
                (Protocol::Dns(_) | Protocol::Dns6(_), IpAddr::V6(a)) => Some(Protocol::Ip6(*a)),
                _ => None,
            });
            if let Some(endpoint) = literal
                && autorelay::is_direct(&endpoint)
            {
                out.insert(endpoint);
            }
        }
    }
    out.into_iter().collect()
}

async fn resolve(name: String) -> (String, Vec<IpAddr>) {
    let query = format!("{}.", name.trim_end_matches('.'));
    let ips = match time::timeout(TIMEOUT, lookup_host((query, 0))).await {
        Ok(Ok(rows)) => rows.map(|addr| addr.ip()).take(32).collect(),
        _ => {
            eprintln!("Cannot resolve announcement {name}, keeping the DNS route");
            Vec::new()
        }
    };
    (name, ips)
}

// Keep the lookup futures alive across mesh events, including during a slow
// resolution. Dropping the node drops its refresh stream.
pub(super) fn updates(base: &[Multiaddr]) -> BoxStream<'static, Vec<Multiaddr>> {
    let names: BTreeSet<_> = base.iter().filter_map(dns_name).collect();
    if names.is_empty() {
        return stream::pending().boxed();
    }
    let mut timer = time::interval(REFRESH);
    timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
    stream::unfold(
        (timer, base.to_vec(), names),
        |(mut timer, base, names)| async move {
            timer.tick().await;
            let ips = stream::iter(names.iter().cloned())
                .map(resolve)
                .buffer_unordered(8)
                .collect()
                .await;
            Some((expanded(&base, &ips), (timer, base, names)))
        },
    )
    .boxed()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostname_rotation_withdraws_old_literals_and_preserves_explicit_routes() -> Result<()> {
        let listen = [
            "/ip4/0.0.0.0/tcp/4517",
            "/ip4/0.0.0.0/udp/4517/quic-v1",
            "/ip6/::/tcp/4517",
        ]
        .map(String::from);
        let base = expand(
            &[
                "gate.test".into(),
                "192.0.2.10".into(),
                "/dns4/gate.test/tcp/4517".into(),
            ],
            &listen,
        )?;
        assert_eq!(base.len(), 5);
        let lookup = |v4: &str| {
            expanded(
                &base,
                &BTreeMap::from([(
                    "gate.test".to_string(),
                    vec![v4.parse().unwrap(), "2001:db8::2".parse().unwrap()],
                )]),
            )
        };
        let old = lookup("192.0.2.20");
        let new = lookup("192.0.2.21");
        assert_eq!(old.len(), 8);
        assert!(old.contains(&"/ip4/192.0.2.20/udp/4517/quic-v1".parse()?));
        assert!(!new.contains(&"/ip4/192.0.2.20/udp/4517/quic-v1".parse()?));
        assert!(new.contains(&"/ip4/192.0.2.21/tcp/4517".parse()?));
        assert!(new.contains(&"/ip6/2001:db8::2/tcp/4517".parse()?));
        assert!(new.contains(&"/ip4/192.0.2.10/tcp/4517".parse()?));
        assert_eq!(expanded(&base, &BTreeMap::new()), base);
        for bad in [
            "bad/name",
            "0.0.0.0",
            "/dns4/gate.test/tcp/0",
            "/ip4/192.0.2.10/tcp/1/p2p-circuit",
        ] {
            assert!(expand(&[bad.into()], &listen).is_err());
        }
        assert!(expand(&["gate.test".into()], &["/ip4/0.0.0.0/tcp/0".into()]).is_err());
        Ok(())
    }
}
