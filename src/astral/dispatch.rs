//! Serialize database work on a dedicated writer thread. Transport
//! tasks submit short jobs and release the writer before network I/O.
use super::peer::Caller;
use super::{journal::Journal, model::Request};
use crate::mesh::ledger::Ledger;
use anyhow::{Result, anyhow};
use serde_json::Value;
use std::{
    sync::{Arc, mpsc},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::{Notify, oneshot, watch};

type Job = Box<dyn FnOnce(&mut Journal, &Ledger, i64) + Send>;

#[derive(Clone)]
pub(super) struct Local {
    queue: mpsc::SyncSender<Job>,
    pub notify: Arc<Notify>,
}
pub(super) fn nanos() -> Result<i64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_nanos()
        .try_into()?)
}

impl Local {
    pub fn start(mut db: Journal, mut ledger: watch::Receiver<Arc<Ledger>>) -> Result<Self> {
        let (tx, queue) = mpsc::sync_channel::<Job>(64);
        std::thread::Builder::new()
            .name("astral-journal".into())
            .spawn(move || {
                let mut next = Instant::now();
                while ledger.has_changed().is_ok() {
                    if Instant::now() >= next {
                        if let Err(e) = nanos().and_then(|now| db.sweep(now)) {
                            eprintln!("Astral cleanup: {e}")
                        }
                        next = Instant::now() + Duration::from_secs(1);
                    }
                    match queue.recv_timeout(next.saturating_duration_since(Instant::now())) {
                        Ok(job) => {
                            if ledger.has_changed().is_err() {
                                break;
                            }
                            let snapshot = ledger.borrow_and_update().clone();
                            if let Ok(now) = nanos() {
                                job(&mut db, &snapshot, now)
                            }
                        }
                        Err(mpsc::RecvTimeoutError::Timeout) => continue,
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                }
            })?;
        Ok(Self {
            queue: tx,
            notify: Arc::new(Notify::new()),
        })
    }

    pub async fn submit<T: Send + 'static>(
        &self,
        work: impl FnOnce(&mut Journal, &Ledger, i64) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let (tx, rx) = oneshot::channel();
        self.queue
            .try_send(Box::new(move |db, ledger, now| {
                let _ = tx.send(work(db, ledger, now));
            }))
            .map_err(|_| anyhow!("journal unavailable"))?;
        rx.await?
    }

    pub async fn execute(
        &self,
        op: &str,
        r: Arc<Request>,
        remote: Option<Caller>,
    ) -> Result<Value> {
        let verb = op.to_owned();
        let result = self
            .submit(move |db, ledger, now| db.run(ledger, &verb, &r, now, remote))
            .await?;
        if matches!(op, "append" | "complete" | "ack" | "remove" | "release") {
            self.notify.notify_waiters();
        }
        Ok(result)
    }
}

pub(super) fn waiting(op: &str, answer: &Value) -> bool {
    match op {
        "outcome" => answer.get("outcome").is_none(),
        "wait" => answer["woke"] == "timeout",
        _ => false,
    }
}
