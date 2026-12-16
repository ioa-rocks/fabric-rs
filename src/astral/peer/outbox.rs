//! Only device publications without a waiting caller can enter the
//! durable outbox. Traverse by rowid so an offline host cannot starve
//! other queues. Keep failed records separate from retryable work.
use super::Network;
use crate::astral::error::Failure;
use anyhow::Result;
use std::sync::Arc;

impl Network {
    pub(super) async fn outbox(self) {
        loop {
            self.retry.notified().await;
            if let Err(e) = self.flush().await {
                eprintln!("Astral outbox: {e}");
            }
        }
    }

    async fn flush(&self) -> Result<()> {
        let mut after = 0;
        loop {
            let batch = self
                .db
                .submit(move |db, ledger, _| db.pending(&ledger.root, after))
                .await?;
            if batch.is_empty() {
                return Ok(());
            }
            for (rowid, request) in batch {
                after = rowid;
                let r = Arc::new(request);
                let failure = match self.route("append", r.clone(), false).await {
                    Ok(_) => None,
                    Err(e) if matches!(e.downcast_ref::<Failure>(), Some(Failure::Offline)) => {
                        continue;
                    }
                    Err(e) => Some(e.to_string()),
                };
                self.db
                    .submit(move |db, _, _| db.settle(&r, failure))
                    .await?;
            }
        }
    }
}
