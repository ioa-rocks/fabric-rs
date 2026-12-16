//! Local diagnostics. Only authenticated links and effective members
//! appear in the live roster. Lapsed entries are reported separately.
use super::Mesh;
use crate::{auth::Member, overlay::Overlay};
use serde_json::{Value, json};
use std::collections::HashMap;

const WARNING_WINDOW: u64 = 30 * 86400;

impl Mesh {
    fn member_status(&self, m: &Member, now: u64, conflict: bool) -> Value {
        let links: Vec<_> = self
            .links
            .values()
            .filter(|l| l.peer == m.peer && l.verified)
            .map(|l| {
                json!({
                    "path": l.path(), "ping": l.rtt.is_some(), "sync": l.synced,
                    "transport": l.transport, "rtt_ms": l.millis(), "dcutr": l.punched,
                    "agent": l.agent
                })
            })
            .collect();
        json!({
            "fingerprint": m.fingerprint,
            "name": m.name, "did": m.did, "peer": m.peer.to_string(), "links": links,
            "local_ip": self.overlay.as_ref().filter(|o| o.active())
                .and_then(|o| o.local_ip(m, now)).map(|ip| ip.to_string()),
            "ip": m.tun.map(|ip|ip.to_string()), "expires": m.expires,
            "expires_soon": m.expires.saturating_sub(now) < WARNING_WINDOW,
            "ip_conflict": conflict, "verbs": m.chain.leaf().terms.verbs,
            "reserved": self.node.relays.reserved(&m.peer)
        })
    }

    pub(super) fn status(&self, now: u64) -> Value {
        let ledger = &self.store.ledger;
        let mut active: Vec<_> = ledger.live(now).into_values().collect();
        active.sort_by_key(|m| m.peer);
        let mut counts = HashMap::new();
        for ip in active.iter().filter_map(|m| m.tun) {
            *counts.entry(ip.addr()).or_insert(0usize) += 1;
        }
        let members: Vec<_> = active
            .into_iter()
            .map(|m| self.member_status(m, now, m.tun.is_some_and(|ip| counts[&ip.addr()] > 1)))
            .collect();
        let mut expired: Vec<_> = ledger.lapsed(now).collect();
        expired.sort_by_key(|m| m.peer);
        let lapsed: Vec<_> = expired
            .into_iter()
            .map(|m| json!({"did": m.did, "name": m.name, "expires": m.expires, "fingerprint": m.fingerprint}))
            .collect();
        let behaviour = self.node.swarm.behaviour();
        let reachability = match behaviour.nat.nat_status() {
            libp2p::autonat::NatStatus::Unknown => "unknown",
            libp2p::autonat::NatStatus::Private => "private",
            libp2p::autonat::NatStatus::Public(_) => "public",
        };
        json!({
            "signer": ledger.signer(), "handovers": ledger.keys.len(),
            "reachable_addrs": self.checks.client.addresses(Some(true)),
            "unreachable_addrs": self.checks.client.addresses(Some(false)),
            "unverified_addrs": self.checks.client.addresses(None),
            "nat": reachability, "nat_confidence": behaviour.nat.confidence(),
            "circle": ledger.root, "circle_name": ledger.name, "local": self.store.local.to_string(),
            "agent": crate::agent(), "refused_inbound": behaviour.gate.refused_inbound,
            "listening": self.node.swarm.listeners().map(ToString::to_string).collect::<Vec<_>>(),
            "members": members, "lapsed": lapsed,
            "overlay": self.overlay.as_ref().is_some_and(Overlay::active),
            "interface": self.overlay.as_ref().filter(|o| o.active()).map(|o| &o.link.name),
            "dns_suffix": self.overlay.as_ref().filter(|o| o.serving_dns()).map(|o| &o.link.suffix),
            "dns": self.overlay.as_ref().is_some_and(Overlay::serving_dns),
            "grantees": self.astral.as_ref().map(|s| s.visitors.active()).unwrap_or_default(),
            "listed": behaviour.gate.policy.listed,
            "queue_host": behaviour.join.as_ref().is_some(),
            "relay": behaviour.gate.serves_relay(),
            "pending_admissions": self.queue.pending_count(now),
            "downloads": self.vault.as_ref().map(|v| v.active_downloads()).unwrap_or_default(),
            "vault": self.vault.is_some(),
            "astral": self.astral.is_some(),
            "announced": self.announced.iter().map(ToString::to_string).collect::<Vec<_>>(),
        })
    }
}
