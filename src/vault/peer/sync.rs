//! Full, idempotent snapshots on connect, after a short write debounce
//! and periodically. Each bucket is authorized and committed separately.
use super::{Network, wire};
use crate::vault::{encode, store::Snapshot};
use anyhow::{Result, ensure};
use futures::AsyncWriteExt;
use libp2p::{PeerId, Stream, StreamProtocol};
use libp2p_stream::Control;
use std::{collections::HashSet, time::Duration};
use tokio::{
    task::JoinSet,
    time::{self, timeout},
};

pub(super) const SYNC: &str = "/vault/sync/2";
const MAX: usize = 32 * 1024 * 1024;
const DEADLINE: Duration = Duration::from_secs(60);

impl Network {
    pub(super) async fn exchange(
        &self,
        peer: PeerId,
        stream: &mut Stream,
        initiator: bool,
    ) -> Result<()> {
        if initiator {
            self.send_snapshot(peer, stream).await?;
        }
        let incoming: Snapshot = wire::read(stream, MAX).await?;
        if !initiator {
            self.send_snapshot(peer, stream).await?;
        }
        for batch in incoming.buckets.unwrap_or_default() {
            ensure!(self.links.borrow().contains(&peer), "disconnected");
            if let Err(e) = self.store.run(move |s| s.receive(peer, batch)).await {
                eprintln!("Vault refused a bucket from {peer}: {e}");
            }
        }
        Ok(())
    }

    async fn send_snapshot(&self, peer: PeerId, stream: &mut Stream) -> Result<()> {
        let raw = self.store.run(move |s| encode(&s.snapshot(peer)?)).await?;
        ensure!(self.links.borrow().contains(&peer), "disconnected");
        ensure!(raw.len() <= MAX, "Vault snapshot exceeds limit");
        stream.write_all(&raw).await?;
        stream.flush().await?;
        Ok(())
    }

    async fn initiate(self, mut control: Control, peer: PeerId) -> Result<()> {
        let mut stream = control.open_stream(peer, StreamProtocol::new(SYNC)).await?;
        self.exchange(peer, &mut stream, true).await?;
        stream.close().await?;
        Ok(())
    }

    pub(super) async fn synchronize(mut self, control: Control) {
        let mut tick = time::interval(Duration::from_secs(30));
        tick.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
        let mut active = HashSet::new();
        let mut pending = HashSet::new();
        let mut calls = JoinSet::new();
        loop {
            let refresh = tokio::select! {
                _ = tick.tick() => true,
                updated = self.links.changed() => {
                    if updated.is_err() { break; }
                    true
                },
                _ = self.store.changed.notified() => {
                    time::sleep(Duration::from_millis(200)).await;
                    true
                },
                Some(result) = calls.join_next(), if !calls.is_empty() => {
                    if let Ok(peer) = result { active.remove(&peer); }
                    false
                }
            };
            if refresh {
                pending = self.links.borrow_and_update().clone();
            }
            // A write during an exchange queues a follow-up for that peer.
            while calls.len() < 8 {
                let Some(peer) = pending.difference(&active).next().copied() else {
                    break;
                };
                pending.remove(&peer);
                active.insert(peer);
                let job = self.clone().initiate(control.clone(), peer);
                calls.spawn(async move {
                    // An authenticated device can run Fabric without Vault.
                    let _ = timeout(DEADLINE, job).await;
                    peer
                });
            }
        }
    }
}
