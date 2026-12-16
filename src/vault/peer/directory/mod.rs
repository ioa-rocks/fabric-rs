//! Volatile operator information. Presence cards and placement reports
//! never authorize access, select sources or permit cache eviction.
mod view;

use super::{Network, encode, wire};
use crate::vault::{nanos, store::Session};
use anyhow::{Result, ensure};
use futures::{AsyncReadExt, AsyncWriteExt, StreamExt, stream};
use libp2p::{PeerId, Stream, StreamProtocol};
use libp2p_stream::Control;
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    sync::Mutex,
    time::Duration,
};
use tokio::{
    sync::{Notify, watch},
    time::{self, timeout},
};

pub(super) const HELLO: &str = "/vault/hello/1";
pub(super) const PLACE: &str = "/vault/place/1";
const LIMIT: usize = 4096;
const MAX: usize = 1024 * 1024;
const REFRESH: Duration = Duration::from_secs(5);

#[derive(Serialize, Deserialize)]
struct Circle {
    did: String,
    name: String,
}

#[derive(Serialize, Deserialize)]
struct Card {
    version: String,
    circles: Option<Vec<Circle>>,
}

#[derive(Serialize, Deserialize)]
struct Request {}

#[derive(Serialize, Deserialize)]
struct Reply {
    places: Option<Vec<Entry>>,
}

#[derive(Serialize, Deserialize)]
struct Entry {
    bucket: String,
    mode: String,
    #[serde(default)]
    folder: bool,
    #[serde(default)]
    keep: i64,
    objects: u64,
    files: Option<u64>,
    held: u64,
}

#[derive(Default)]
struct Observation {
    card: Option<Card>,
    places: HashMap<String, Entry>,
    at: i64,
}

#[derive(Default)]
pub(in crate::vault) struct Directory {
    links: Option<watch::Receiver<HashSet<PeerId>>>,
    reports: Mutex<HashMap<PeerId, Observation>>,
    refresh: Notify,
}

impl Directory {
    pub(super) fn online(links: watch::Receiver<HashSet<PeerId>>) -> Self {
        Self {
            links: Some(links),
            ..Default::default()
        }
    }

    fn record(
        &self,
        peer: PeerId,
        card: Option<Card>,
        reply: Option<Reply>,
        policy: &crate::participation::Participation,
    ) -> Result<()> {
        let mut reports = self
            .reports
            .lock()
            .map_err(|_| anyhow::anyhow!("Vault directory unavailable"))?;
        let obs = reports.entry(peer).or_default();
        obs.card = card;
        if let Some(reply) = reply {
            obs.at = nanos()?;
            obs.places = reply
                .places
                .unwrap_or_default()
                .into_iter()
                .filter(|e| e.valid() && policy.accepts(&e.bucket, peer))
                .map(|entry| (entry.bucket.clone(), entry))
                .collect();
        }
        Ok(())
    }
}

impl Entry {
    fn valid(&self) -> bool {
        self.bucket.len() == 64
            && self.bucket.bytes().all(|c| c.is_ascii_hexdigit())
            && matches!(self.mode.as_str(), "" | "full" | "cache")
            && self.keep >= 0
            && (self.keep == 0 || self.mode == "cache")
            && self.objects <= i64::MAX as u64
            && self.files.is_none_or(|f| f <= self.objects)
            && self.held <= self.files.unwrap_or(self.objects)
    }
}

impl Network {
    pub(super) async fn describe(
        &self,
        peer: PeerId,
        stream: &mut Stream,
        hello: bool,
    ) -> Result<()> {
        let bytes = if hello {
            let card = self.store.local(move |s| s.card(peer)).await?;
            let mut card = serde_json::to_vec(&card)?;
            card.push(b'\n');
            card
        } else {
            let _: Request = wire::request(stream).await?;
            let reply = self.store.local(move |s| s.placements(peer)).await?;
            encode(&reply)?
        };
        ensure!(
            bytes.len() <= MAX && self.links.borrow().contains(&peer),
            "cannot send Vault report"
        );
        stream.write_all(&bytes).await?;
        stream.flush().await?;
        Ok(())
    }

    // A listing returns immediately. Coalesce polls during a slow request.
    pub(super) async fn observe(self, control: Control) {
        let dir = &self.store.peer_reports;
        let policy = &self.store.policy;
        let links = &self.links;
        loop {
            dir.refresh.notified().await;
            let peers = self.links.borrow().clone();
            if peers.is_empty() {
                continue;
            }
            let now = time::Instant::now();
            stream::iter(peers)
                .for_each_concurrent(4, |peer| {
                    let control = control.clone();
                    async move {
                        let (hello, places) = tokio::join!(
                            timeout(Duration::from_secs(5), card(control.clone(), peer)),
                            timeout(Duration::from_secs(10), placements(control, peer))
                        );
                        if links.borrow().contains(&peer) {
                            let _ = dir.record(
                                peer,
                                hello.ok().and_then(Result::ok),
                                places.ok().and_then(Result::ok),
                                policy,
                            );
                        }
                    }
                })
                .await;
            time::sleep_until(now + REFRESH).await;
        }
    }
}

async fn card(mut control: Control, peer: PeerId) -> Result<Card> {
    let stream = control
        .open_stream(peer, StreamProtocol::new(HELLO))
        .await?;
    let mut input = vec![];
    stream.take(65537).read_to_end(&mut input).await?;
    ensure!(input.len() <= 65536, "oversized hello");
    Ok(serde_json::from_slice(&input)?)
}

async fn placements(mut control: Control, peer: PeerId) -> Result<Reply> {
    let mut stream = control
        .open_stream(peer, StreamProtocol::new(PLACE))
        .await?;
    stream.write_all(&encode(&Request {})?).await?;
    stream.flush().await?;
    let reply: Reply = wire::read(&mut stream, MAX).await?;
    ensure!(
        reply.places.as_ref().is_none_or(|v| v.len() <= LIMIT),
        "too many placements"
    );
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_placement_can_omit_files_but_counts_must_agree() -> Result<()> {
        let bucket = "f".repeat(64);
        let legacy = serde_json::json!({"bucket":bucket,"mode":"cache","objects":3,"held":2});
        let mut entry: Entry = crate::auth::decode(&encode(&legacy)?)?;
        assert!(entry.valid() && entry.files.is_none());
        entry.files = Some(1);
        assert!(!entry.valid());
        entry.files = Some(4);
        assert!(!entry.valid());
        entry.files = Some(2);
        entry.keep = -1;
        assert!(!entry.valid());
        entry.keep = 10;
        assert!(entry.valid());
        entry.mode = "full".into();
        assert!(!entry.valid());
        Ok(())
    }
}
