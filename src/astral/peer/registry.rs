//! Exchange a full snapshot on auth, hosting changes and the periodic
//! refresh. Learning a route only wakes the outbox to avoid echo loops.
use super::{
    Network,
    wire::{Query, Registry},
};
use anyhow::Result;
use futures::{StreamExt, stream};
use libp2p::PeerId;
use std::time::Duration;
use tokio::time;

impl Network {
    pub(super) async fn hosted(&self) -> Result<Registry> {
        self.db
            .submit(|db, ledger, now| db.registry(ledger, (now / 1_000_000_000) as u64))
            .await
    }

    pub(super) async fn learn(&self, peer: PeerId, registry: Registry) -> Result<()> {
        self.check(peer)?;
        self.db
            .submit(move |db, ledger, now| {
                db.learn(ledger, peer, registry, (now / 1_000_000_000) as u64)
            })
            .await?;
        self.retry.notify_one();
        Ok(())
    }

    pub(super) async fn refresh(mut self) {
        let mut tick = time::interval(Duration::from_secs(10));
        tick.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _=tick.tick()=>{},
                _=self.announce.notified()=>{},
                result=self.links.changed()=>if result.is_err(){break},
                result=self.ledger.changed()=>if result.is_err(){break},
            }
            let peers = self.links.borrow().iter().copied().collect::<Vec<_>>();
            let Ok(mine) = self.hosted().await else {
                continue;
            };
            let net = &self;
            stream::iter(peers)
                .for_each_concurrent(8, |peer| {
                    let query = Query::registry(mine.clone());
                    async move {
                        if let Ok(answer) = net.send(peer, query).await {
                            let _ = net.learn(peer, answer.registry).await;
                        }
                    }
                })
                .await;
            self.retry.notify_one();
        }
    }
}
