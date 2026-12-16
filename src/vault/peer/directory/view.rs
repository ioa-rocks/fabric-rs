//! Report only the shared circle and the intersection of current sync
//! scopes. Keep private paths, policies and object names off the wire.
use super::*;
use crate::{auth, vault::store::Bucket};
use serde_json::{Value, json};

impl Session<'_> {
    pub(super) fn card(&self, peer: PeerId) -> Result<Card> {
        ensure!(
            self.ledger.live(auth::now()?).contains_key(&peer),
            "inactive peer"
        );
        Ok(Card {
            version: env!("CARGO_PKG_VERSION").into(),
            circles: Some(vec![Circle {
                did: self.ledger.root.clone(),
                name: self.ledger.name.clone(),
            }]),
        })
    }

    pub(super) fn placements(&self, peer: PeerId) -> Result<Reply> {
        let mut places = vec![];
        for b in self.catalog(None)? {
            if !self.policy.shares(&b.id, peer) || self.peer_may(peer, &b.id, "sync").is_err() {
                continue;
            }
            let stats = self.visible_summary(&b, Some(peer))?;
            let folder = self.folder_path(&b.id)?.is_some();
            places.push(Entry {
                bucket: b.id,
                mode: if b.mode == "none" {
                    String::new()
                } else {
                    b.mode
                },
                folder,
                keep: stats.keep,
                objects: stats.objects,
                files: Some(stats.files),
                held: stats.held,
            });
            if places.len() == LIMIT {
                break;
            }
        }
        Ok(Reply {
            places: Some(places),
        })
    }

    pub(in crate::vault) fn peer_view(&self, bucket: Option<&Bucket>) -> Result<Vec<Value>> {
        let view = self.peer_reports;
        let Some(links) = &view.links else {
            return Ok(vec![]);
        };
        view.refresh.notify_one();
        let now = auth::now()?;
        let live = self.ledger.live(now);
        let connected = links.borrow().clone();
        let mut reports = view
            .reports
            .lock()
            .map_err(|_| anyhow::anyhow!("Vault directory unavailable"))?;
        reports.retain(|peer, _| live.contains_key(peer));
        let mut rows = vec![];
        for (&peer, member) in &live {
            if peer == self.me.peer {
                continue;
            }
            let report = reports.get(&peer);
            let online = connected.contains(&peer);
            let row = if let Some(b) = bucket {
                if !self.policy.accepts(&b.id, peer) {
                    continue;
                }
                let Some(answer) = report else { continue };
                let Some(entry) = answer.places.get(&b.id) else {
                    continue;
                };
                if self
                    .ledger
                    .authorize(&member.chain, &member.did, "bucket", &b.id, "sync", now)
                    .is_err()
                {
                    continue;
                }
                json!({"peer_id":peer.to_string(),"name":member.name,"at":answer.at,
                    "mode":entry.mode,"folder":entry.folder,"keep":entry.keep,
                    "objects":entry.objects,"files":entry.files.unwrap_or(entry.objects),
                    "held":entry.held,"connected":online})
            } else {
                if !online {
                    continue;
                }
                let card = report.and_then(|r| r.card.as_ref());
                let circles = card.and_then(|c| c.circles.as_deref()).unwrap_or_default();
                json!({"peer_id":peer.to_string(),"name":member.name,"vault":card.is_some(),
                    "shared":[self.ledger.name],"circles":circles,
                    "version":card.map(|c|c.version.as_str()).unwrap_or_default()})
            };
            rows.push((&member.name, peer, row));
        }
        rows.sort_by_key(|(name, peer, _)| (*name, *peer));
        Ok(rows.into_iter().map(|(_, _, row)| row).collect())
    }
}
