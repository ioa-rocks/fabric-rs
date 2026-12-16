//! Schedule only inside a running daemon. A slow scrub must not delay
//! the next reclaim. Metadata transactions serialize all removals.
use crate::vault::store::Store;
use std::time::Duration;
use tokio::time::{self, Instant, Interval, MissedTickBehavior};

const HOUR: Duration = Duration::from_secs(3600);

fn hourly() -> Interval {
    let mut interval = time::interval_at(Instant::now() + HOUR, HOUR);
    interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
    interval
}

impl Store {
    pub async fn maintain(self) {
        tokio::join!(self.reclaim_loop(), self.scrub_loop());
    }

    pub async fn reclaim(&self, dry: bool) -> anyhow::Result<serde_json::Value> {
        let report = self.run(move |s| s.reclaim(dry)).await?;
        if !dry && report["blobs"] != 0 {
            self.changed.notify_one();
            self.downloads.enforce();
        }
        Ok(report)
    }

    async fn reclaim_loop(&self) {
        let mut tick = hourly();
        loop {
            tick.tick().await;
            match self.reclaim(false).await {
                Ok(report) if report["blobs"] != 0 => {
                    eprintln!(
                        "Vault reclaimed {} blobs ({} bytes)",
                        report["blobs"], report["bytes"]
                    );
                }
                Err(e) => eprintln!("Vault reclaim: {e}"),
                _ => (),
            }
        }
    }

    async fn scrub_loop(&self) {
        let mut tick = hourly();
        loop {
            tick.tick().await;
            match self.scrub_due().await {
                Ok(Some(report)) => eprintln!(
                    "Vault scrub checked {} blobs, {} damaged, {} unreadable",
                    report["checked"],
                    report["corrupt"].as_array().map_or(0, Vec::len),
                    report["unreadable"]
                ),
                Ok(None) => (),
                Err(e) => eprintln!("Vault scrub: {e}"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::FutureExt;

    #[tokio::test(start_paused = true)]
    async fn maintenance_waits_an_hour_and_skips_missed_ticks() {
        let mut timer = hourly();
        assert!(timer.tick().now_or_never().is_none());
        time::advance(HOUR).await;
        timer.tick().await;
        time::advance(HOUR * 5).await;
        timer.tick().await;
        assert!(timer.tick().now_or_never().is_none());
    }
}
