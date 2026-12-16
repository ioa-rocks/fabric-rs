//! One length-prefixed JSON call per local Unix socket connection.
//! Network requests are executed by the existing mesh, with no second
//! copy of the device identity and no passphrase in the daemon.
use crate::local_socket::{OwnerListener, socket};
use anyhow::{Context, Result, ensure};
use axum::serve::Listener;
use base64::{Engine, prelude::BASE64_STANDARD as B64};
use std::{
    fs::{self, File},
    path::Path,
    sync::Arc,
};
use tokio::{
    sync::{Semaphore, mpsc, oneshot},
    time::timeout,
};

pub(crate) use fabric_client::control::Request;
use fabric_client::control::{DEADLINE, Response, call, read, write};
pub(crate) type Reply = oneshot::Sender<Response>;
type Call = (Request, Reply);

pub(crate) struct Server {
    worker: tokio::task::JoinHandle<()>,
    directory: File,
    calls: mpsc::Receiver<Call>,
}

impl Server {
    pub fn bind(path: &Path) -> Result<Self> {
        let directory = File::open(path)?;
        let mut listener = OwnerListener::bind(&directory)?;
        let (tx, calls) = mpsc::channel(16);
        let worker = tokio::spawn(async move {
            let limit = Arc::new(Semaphore::new(16));
            loop {
                let (mut stream, _) = listener.accept().await;
                let Ok(permit) = limit.clone().try_acquire_owned() else {
                    continue;
                };
                let tx = tx.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = timeout(DEADLINE, async {
                        let request = read(&mut stream).await?;
                        let (reply, rx) = oneshot::channel();
                        tx.send((request, reply))
                            .await
                            .map_err(|_| anyhow::anyhow!("mesh stopped"))?;
                        write(&mut stream, rx.await?).await
                    })
                    .await;
                });
            }
        });
        Ok(Self {
            worker,
            directory,
            calls,
        })
    }

    pub async fn next(server: &mut Option<Self>) -> Result<Call> {
        match server {
            Some(s) => s.calls.recv().await.context("control listener stopped"),
            None => std::future::pending().await,
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.worker.abort();
        let _ = fs::remove_file(socket(&self.directory));
    }
}

pub(crate) async fn queue(
    state: &Path,
    peer: Option<libp2p::PeerId>,
    bytes: Vec<u8>,
) -> Result<Vec<u8>> {
    let result = call(
        state,
        Request::Queue {
            peer: peer.map(|p| p.to_string()),
            body: B64.encode(bytes),
        },
    )
    .await?;
    Ok(B64.decode(result)?)
}

pub async fn graph(state: &Path, json: bool) -> Result<String> {
    call(state, Request::Graph { json }).await
}

pub async fn status(state: &Path) -> Result<String> {
    call(state, Request::Status).await
}

async fn circle_status(item: &crate::circle::selection::Held) -> Result<serde_json::Value> {
    if item.retired {
        return Ok(serde_json::json!({"circle": item.did, "state": "retired"}));
    }
    let mut value: serde_json::Value = serde_json::from_str(&status(&item.root).await?)?;
    ensure!(
        value["circle"] == item.did,
        "unexpected control socket identity"
    );
    value["state"] = "running".into();
    Ok(value)
}

/// Query independent sockets concurrently. A stale socket or unexpected
/// response must not hide the other circles' reports.
pub async fn all_status(state: &Path) -> Result<String> {
    use futures::{StreamExt, stream};
    let circles = crate::circle::selection::held(state)?;
    let report = stream::iter(circles)
        .map(|item| async move {
            let value = circle_status(&item).await.unwrap_or_else(|error| {
                serde_json::json!({
                    "circle": item.did, "state": "unavailable", "error": format!("{error:#}")
                })
            });
            (item.label, value)
        })
        .buffer_unordered(8)
        .collect::<std::collections::BTreeMap<_, _>>()
        .await;
    Ok(serde_json::to_string_pretty(&report)?)
}
