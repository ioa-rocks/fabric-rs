//! One local HTTP operation per connection. The signing seed never
//! leaves the CLI process.
use super::{credential::Signer, model::Request};
use crate::local_socket::socket;
use anyhow::{Context, Result, ensure};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{body::Bytes, client::conn::http1};
use hyper_util::rt::TokioIo;
use serde_json::Value;
use std::{fs::File, path::Path, time::Duration};
use tokio::net::UnixStream;

pub(super) struct Client {
    directory: File,
    signer: Option<Signer>,
}

impl Client {
    pub fn open(root: &Path, key: Option<&Path>) -> Result<Self> {
        Ok(Self {
            directory: File::open(root.join("store/astral"))
                .context("start the node with up first")?,
            signer: key.map(Signer::read).transpose()?,
        })
    }

    pub async fn call(&self, op: &str, mut r: Request) -> Result<Value> {
        if let Some(signer) = &self.signer {
            ensure!(
                !op.starts_with("mirror-")
                    && !matches!(
                        op,
                        "status" | "hosts" | "subjects" | "drain" | "remove" | "read" | "cursor"
                    ),
                "operator operation cannot use worker key"
            );
            signer.sign(op, &mut r)?;
        }
        let limit = Duration::from_secs(10 + u64::from(r.timeout_s));
        tokio::time::timeout(limit, self.exchange(op, &r)).await?
    }

    async fn exchange(&self, op: &str, r: &Request) -> Result<Value> {
        let stream = UnixStream::connect(socket(&self.directory)).await?;
        let (mut sender, connection) = http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(connection);
        let get = op == "status";
        let bytes = if get { vec![] } else { serde_json::to_vec(r)? };
        let request = hyper::Request::builder()
            .method(if get { "GET" } else { "POST" })
            .uri(format!("http://astral/v0/{op}"))
            .header("host", "astral")
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(bytes)))?;
        let reply = sender.send_request(request).await?;
        let status = reply.status();
        let raw = Limited::new(reply.into_body(), 8 << 20)
            .collect()
            .await
            .map_err(anyhow::Error::from_boxed)?
            .to_bytes();
        ensure!(
            status.is_success(),
            "{status}: {}",
            String::from_utf8_lossy(&raw)
        );
        Ok(serde_json::from_slice(&raw)?)
    }
}
