//! A fresh local view determines which remote observations can be shown.
use super::Mesh;
use crate::mesh::routes::Link;
use libp2p::PeerId;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Serialize, Deserialize)]
pub(in crate::mesh) struct Report {
    a: String,
    b: String,
    #[serde(default)]
    rtt: f64,
    #[serde(default)]
    transport: String,
    #[serde(default)]
    relayed: bool,
}

impl Report {
    fn validate_source(mut self, source: &str) -> Option<Self> {
        if self.b == source {
            std::mem::swap(&mut self.a, &mut self.b);
        }
        if self.a != source
            || self.b == source
            || self.b.len() > 128
            || !self.rtt.is_finite()
            || self.rtt < 0.0
            || self.rtt > 60_000.0
            || !matches!(
                self.transport.as_str(),
                "" | "tcp" | "quic" | "webrtc" | "webtransport"
            )
        {
            return None;
        }
        Some(self)
    }

    fn pair(&self) -> (&str, &str) {
        if self.a < self.b {
            (&self.a, &self.b)
        } else {
            (&self.b, &self.a)
        }
    }
}

pub(super) struct View {
    local: String,
    names: BTreeMap<String, String>,
    own: BTreeMap<String, Report>,
    pub sources: BTreeSet<PeerId>,
}

impl View {
    pub fn new(mesh: &Mesh, now: u64) -> Self {
        let members = mesh.store.ledger.live(now);
        let mut best: BTreeMap<PeerId, &Link> = BTreeMap::new();
        if members.contains_key(&mesh.store.local) {
            for link in mesh
                .links
                .values()
                .filter(|l| l.verified && members.contains_key(&l.peer))
            {
                let rank = |l: &Link| (l.relayed, l.rtt.is_none(), l.rtt, l.transport);
                if best
                    .get(&link.peer)
                    .is_none_or(|prev| rank(link) < rank(prev))
                {
                    best.insert(link.peer, link);
                }
            }
        }
        let local = mesh.store.local.to_string();
        let sources = best.keys().copied().collect();
        let own = best
            .into_values()
            .map(|link| {
                let b = link.peer.to_string();
                (
                    b.clone(),
                    Report {
                        a: local.clone(),
                        b,
                        transport: link.transport.into(),
                        relayed: link.relayed,
                        rtt: link.millis().unwrap_or_default(),
                    },
                )
            })
            .collect();
        let names = members
            .into_iter()
            .map(|(peer, m)| (peer.to_string(), m.name.clone()))
            .collect();
        Self {
            local,
            names,
            own,
            sources,
        }
    }

    fn visible(&self, row: &Report) -> bool {
        self.own.contains_key(&row.a) && self.names.contains_key(&row.b) && row.b != self.local
    }

    // Bound each reporter to one observation per eligible neighbor before
    // counting against the aggregate limit.
    pub fn filter(&self, peer: PeerId, rows: Vec<Report>) -> Vec<Report> {
        let source = peer.to_string();
        let mut seen = BTreeSet::new();
        rows.into_iter()
            .filter_map(|row| row.validate_source(&source))
            .filter(|row| self.visible(row) && seen.insert(row.b.clone()))
            .collect()
    }

    pub fn response(&self, peer: PeerId) -> Option<Vec<u8>> {
        // All verified members currently share the single active circle.
        if !self.sources.contains(&peer) {
            return None;
        }
        let mut bytes = Vec::new();
        ciborium::into_writer(&self.own.values().collect::<Vec<_>>(), &mut bytes).ok()?;
        Some(bytes)
    }

    fn links<'a>(&'a self, reports: &'a [Report]) -> Vec<&'a Report> {
        let mut edges = BTreeMap::new();
        for row in self.own.values() {
            edges.insert(row.pair(), row);
        }
        for row in reports {
            // Only connected reporters, known members and edges we cannot measure.
            if !self.visible(row) {
                continue;
            }
            let rank = |r: &Report| (r.rtt == 0.0, r.relayed, r.a > r.b);
            if edges
                .get(&row.pair())
                .is_none_or(|prev| rank(row) < rank(prev))
            {
                edges.insert(row.pair(), row);
            }
        }
        edges.into_values().collect()
    }

    fn label(&self, peer: &str) -> String {
        let name = self
            .names
            .get(peer)
            .filter(|s| !s.is_empty())
            .map_or(peer, String::as_str);
        let printable: String = name.chars().flat_map(char::escape_debug).collect();
        if peer == self.local {
            format!("{printable} (this node)")
        } else {
            printable
        }
    }

    pub fn render(&self, json: bool, reports: &[Report]) -> String {
        let links = self.links(reports);
        if json {
            let peers: Vec<_> = self
                .names
                .iter()
                .filter(|(id, _)| **id != self.local)
                .map(|(id, name)| {
                    json!({
                        "id": id, "name": name, "member": true,
                        "connected": self.own.contains_key(id)
                    })
                })
                .collect();
            let links: Vec<_> = links.iter().map(|l| json!({
                "a":l.a, "b":l.b, "rtt_ms":l.rtt, "transport":l.transport, "relayed":l.relayed
            })).collect();
            return format!(
                "{:#}",
                json!({"self":self.local, "peers":peers,"links":links})
            );
        }
        if links.is_empty() {
            return "no live links reported".into();
        }
        links
            .into_iter()
            .map(|link| {
                let rtt = if link.rtt > 0.0 {
                    format!("{:.1} ms", link.rtt)
                } else {
                    "?".into()
                };
                let relay = if link.relayed { " RELAYED" } else { "" };
                format!(
                    "{:<18} <-> {:<18} {rtt:>9}  {}{relay}",
                    self.label(&link.a),
                    self.label(&link.b),
                    link.transport
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(a: &str, b: &str, rtt: f64) -> Report {
        Report {
            a: a.into(),
            b: b.into(),
            rtt,
            transport: "tcp".into(),
            relayed: false,
        }
    }

    #[test]
    fn only_authenticated_endpoints_can_report_and_measurements_must_be_valid() {
        assert!(link("a", "b", 2.0).validate_source("c").is_none());
        assert!(link("a", "a", 2.0).validate_source("a").is_none());
        for rtt in [f64::NAN, f64::INFINITY, -1.0] {
            assert!(link("a", "b", rtt).validate_source("a").is_none());
        }
        let mut forged = link("a", "b", 0.0);
        forged.transport = "tcp\nother".into();
        assert!(forged.validate_source("b").is_none());
    }

    #[test]
    fn measured_edge_wins_independent_of_response_order() {
        let mut view = View {
            local: "self".into(),
            names: ["a", "b"].map(|id| (id.into(), id.into())).into(),
            own: ["a", "b"]
                .map(|id| (id.into(), link("self", id, 1.0)))
                .into(),
            sources: BTreeSet::new(),
        };
        let mut reports = [link("a", "b", 0.0), link("b", "a", 12.0)];
        for _ in 0..2 {
            let edges = view.links(&reports);
            assert_eq!(edges.len(), 3);
            assert_eq!(edges[0].rtt, 12.0);
            reports.reverse();
        }
        view.own.remove("b");
        let edges = view.links(&reports);
        assert_eq!(edges.len(), 2);
        assert_eq!(edges[0].rtt, 0.0);
    }
}
