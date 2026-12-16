//! Reconsider full placements on new links, edits and manual repair.
//! A failed peer or absent file must not prevent later work.
use super::{Store, Transfer};
use futures::{StreamExt, stream};
use std::time::Duration;
use tokio::time;

impl Store {
    pub(crate) async fn replicate(self) {
        let Some(mut sources) = self.downloads.sources.clone() else {
            return;
        };
        let mut tick = time::interval(Duration::from_secs(30));
        tick.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _=tick.tick()=>(),
                _=self.downloads.wake.notified()=>time::sleep(Duration::from_millis(200)).await,
                updated=sources.links.changed()=>if updated.is_err(){break},
            }
            if sources.links.borrow_and_update().is_empty() {
                continue;
            }
            let targets = match self.run(|s| s.missing()).await {
                Ok(targets) => targets,
                Err(err) => {
                    eprintln!("Vault replication scan: {err}");
                    continue;
                }
            };
            stream::iter(targets)
                .for_each_concurrent(3, |target| async {
                    if let Ok(mut transfer) = Transfer::new(self.clone(), target) {
                        let mut offset = 0;
                        while let Ok(available) = transfer.window(offset).await {
                            if available.end == available.size || available.end <= offset {
                                break;
                            }
                            offset = available.end;
                        }
                    }
                })
                .await;
        }
    }
}
