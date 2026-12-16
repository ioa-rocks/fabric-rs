//! One budget pass at a time. Only a fresh, positive answer from a
//! connected full holder permits eviction. Missing answers keep data.
use super::{Answer, Hold, Network, encode, wire};
use crate::vault::store::Budget;
use anyhow::{Result, ensure};
use futures::{AsyncWriteExt, StreamExt, stream};
use libp2p::{PeerId, StreamProtocol};
use libp2p_stream::Control;
use std::{collections::HashMap, time::Duration};
use tokio::time::{self, timeout};

const BATCH: usize = 256;
const INTERVAL: Duration = Duration::from_secs(600);
const DEADLINE: Duration = Duration::from_secs(30);

impl Network {
    pub(super) async fn enforce_cache(mut self, control: Control) {
        let mut tick = time::interval(INTERVAL);
        tick.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _=tick.tick()=>{},
                result=self.links.changed()=>if result.is_err(){break},
                _=self.store.downloads.cache_changed()=>{},
            }
            time::sleep(Duration::from_millis(250)).await;
            if let Err(e) = self.pass(&control).await {
                eprintln!("Vault cache pass: {e}");
            }
        }
    }

    async fn pass(&self, control: &Control) -> Result<()> {
        let downloads = self.store.downloads.clone();
        let roots = self.store.local(|s| Ok(s.roots.clone())).await?;
        tokio::task::spawn_blocking(move || roots.all().try_for_each(|b| downloads.sweep(b)))
            .await??;
        for budget in self.store.local(|s| s.budgets()).await? {
            if let Err(e) = self.trim(control, budget).await {
                eprintln!("Vault cache: {e}");
            }
        }
        Ok(())
    }

    async fn trim(&self, control: &Control, budget: Budget) -> Result<()> {
        let config = budget.clone();
        let plan = self.store.local(move |s| s.cache_plan(&config)).await?;
        let mut bytes = plan.bytes;
        let mut unconfirmed = 0;
        let mut queue = plan.candidates.into_iter();
        while bytes > budget.keep {
            let batch = queue.by_ref().take(BATCH).collect::<Vec<_>>();
            if batch.is_empty() {
                break;
            }
            let hashes = batch.iter().map(|c| c.hash.clone()).collect();
            let confirmed = self.confirm(control, &budget.bucket, hashes).await;
            if confirmed.is_empty() {
                // No deletion is possible. An offline node need not rescan
                // its whole catalog for every batch of 256 candidates.
                unconfirmed += i64::try_from(batch.len())?;
                continue;
            }
            let config = budget.clone();
            let downloads = self.store.downloads.clone();
            let links = self.links.clone();
            let (left, missed) = self
                .store
                .run(move |s| {
                    let known = confirmed
                        .into_iter()
                        .filter(|(_, p)| links.borrow().contains(p))
                        .collect();
                    s.evict(&config, &batch, known, &downloads)
                })
                .await?;
            bytes = left;
            unconfirmed += missed;
        }
        self.store
            .local(move |s| s.report_cache(&budget, bytes, unconfirmed))
            .await
    }

    async fn confirm(
        &self,
        control: &Control,
        bucket: &str,
        hashes: Vec<String>,
    ) -> HashMap<String, PeerId> {
        let peers: Vec<_> = self.links.borrow().iter().copied().collect();
        let req = Hold {
            bucket: bucket.into(),
            hashes,
        };
        let calls = stream::iter(peers)
            .map(|peer| self.ask(control.clone(), peer, &req))
            .buffer_unordered(4);
        tokio::pin!(calls);
        let mut confirmed = HashMap::new();
        // Bound the age of the first confirmation even if another peer stalls.
        let _ = timeout(DEADLINE, async {
            while let Some(reply) = calls.next().await {
                if let Ok((peer, answer)) = reply {
                    for (hash, held) in req.hashes.iter().zip(answer.held) {
                        if held {
                            confirmed.insert(hash.clone(), peer);
                        }
                    }
                    if confirmed.len() == req.hashes.len() {
                        break;
                    }
                }
            }
        })
        .await;
        confirmed
    }

    async fn ask(
        &self,
        mut control: Control,
        peer: PeerId,
        req: &Hold,
    ) -> Result<(PeerId, Answer)> {
        let bucket = req.bucket.clone();
        self.store.local(move |s| s.can_ask(peer, &bucket)).await?;
        ensure!(self.links.borrow().contains(&peer), "holder disconnected");
        let mut stream = control
            .open_stream(peer, StreamProtocol::new("/vault/hold/1"))
            .await?;
        stream.write_all(&encode(req)?).await?;
        stream.flush().await?;
        let answer: Answer = wire::read(&mut stream, 1024).await?;
        ensure!(
            answer.committed && answer.held.len() == req.hashes.len(),
            "unconfirmed"
        );
        Ok((peer, answer))
    }
}
