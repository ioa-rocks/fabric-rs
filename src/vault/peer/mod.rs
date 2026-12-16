//! File protocols run only for authenticated mesh peers. The store checks
//! both live admissions and the bucket before opening any content.
mod bao;
mod cache;
mod directory;
pub(super) use directory::Directory;
mod download;
pub(super) use download::{Downloads, Target, Transfer};
mod serve;
mod sync;
mod wire;

use super::{encode, store::Store};
use anyhow::{Result, ensure};
use futures::{AsyncWriteExt, StreamExt};
use libp2p::{PeerId, Stream, StreamProtocol};
use libp2p_stream::Control;
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, time::Duration};
use tokio::{sync::watch, task::JoinSet, time::timeout};

const IDLE: Duration = Duration::from_secs(120);

#[derive(Clone)]
pub(super) struct Network {
    store: Store,
    links: watch::Receiver<HashSet<PeerId>>,
}

#[derive(Deserialize, Serialize)]
struct Header {
    found: bool,
    size: u64,
}

#[derive(Deserialize, Serialize)]
struct Hold {
    bucket: String,
    hashes: Vec<String>,
}

#[derive(Deserialize, Serialize)]
struct Answer {
    committed: bool,
    held: Vec<bool>,
}

impl Network {
    pub fn start(
        store: &mut Store,
        mut control: Control,
        links: watch::Receiver<HashSet<PeerId>>,
        tasks: &mut JoinSet<()>,
    ) -> Result<()> {
        store.downloads.connect(control.clone(), links.clone());
        store.peer_reports = std::sync::Arc::new(Directory::online(links.clone()));
        let net = Network {
            store: store.clone(),
            links,
        };
        tasks.spawn(net.clone().observe(control.clone()));
        tasks.spawn(store.clone().replicate());
        tasks.spawn(net.clone().enforce_cache(control.clone()));
        for protocol in [
            "/vault/hold/1",
            "/vault/blob/2",
            "/vault/blob/3",
            sync::SYNC,
            directory::HELLO,
            directory::PLACE,
        ] {
            let mut incoming = control.accept(StreamProtocol::new(protocol))?;
            let net = net.clone();
            tasks.spawn(async move {
                let mut calls = JoinSet::new();
                loop {
                    tokio::select! {
                        call = incoming.next() => {
                            let Some((peer, stream)) = call else { break };
                            if calls.len() < 8 && net.links.borrow().contains(&peer) {
                                let net = net.clone();
                                calls.spawn(async move {
                                    let _ = net.respond(protocol, peer, stream).await;
                                });
                            }
                        }
                        _ = calls.join_next(), if !calls.is_empty() => {}
                    }
                }
            });
        }
        tasks.spawn(net.synchronize(control));
        Ok(())
    }

    async fn respond(&self, protocol: &str, peer: PeerId, mut stream: Stream) -> Result<()> {
        if matches!(protocol, directory::HELLO | directory::PLACE) {
            timeout(
                Duration::from_secs(30),
                self.describe(peer, &mut stream, protocol == directory::HELLO),
            )
            .await??;
        } else if protocol == sync::SYNC {
            timeout(
                Duration::from_secs(60),
                self.exchange(peer, &mut stream, false),
            )
            .await??;
        } else if protocol == "/vault/hold/1" {
            let req: Hold = timeout(Duration::from_secs(30), wire::request(&mut stream)).await??;
            let n = req.hashes.len();
            ensure!(n <= 256, "too many hashes");
            let (committed, held) = self
                .store
                .run(move |s| s.holdings(peer, &req.bucket, &req.hashes))
                .await
                .unwrap_or_else(|_| (false, vec![false; n]));
            let bytes = encode(&Answer { committed, held })?;
            timeout(IDLE, stream.write_all(&bytes)).await??;
        } else {
            self.serve(peer, &mut stream, protocol == "/vault/blob/3")
                .await?;
        }
        timeout(IDLE, stream.close()).await??;
        Ok(())
    }
}
