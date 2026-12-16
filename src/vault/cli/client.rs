//! A daemon connection is preferred. Fall back to the same router
//! in-process only when the socket is absent or stale and the device
//! store can be locked. Never retry a request after sending it.
use super::super::{api, store::Store};
use crate::local_socket::socket;
use anyhow::{Context, Result, bail};
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, Response, StatusCode, header},
};
use futures::TryStreamExt;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use serde_json::Value;
use std::{fs::File, io::ErrorKind, path::Path};
use tokio::{
    io::{AsyncWrite, AsyncWriteExt},
    net::UnixStream,
};
use tokio_util::io::ReaderStream;
use tower::ServiceExt;

pub(super) enum Client {
    Daemon(File),
    Offline(Router),
}

pub(super) fn path(bucket: &str, tail: &str, query: &[(&str, &str)]) -> String {
    let component = url::form_urlencoded::byte_serialize(bucket.as_bytes())
        .collect::<String>()
        .replace('+', "%20");
    let mut url = format!("/v0/buckets/{component}/{tail}");
    if !query.is_empty() {
        url.push('?');
        url.push_str(
            &url::form_urlencoded::Serializer::new(String::new())
                .extend_pairs(query)
                .finish(),
        );
    }
    url
}

impl Client {
    pub async fn open(root: &Path) -> Result<Self> {
        let dir = root.join("store/vault");
        if dir.try_exists()? {
            let file = File::open(&dir)?;
            match UnixStream::connect(socket(&file)).await {
                Ok(_) => return Ok(Self::Daemon(file)),
                Err(e)
                    if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::ConnectionRefused) => {}
                Err(e) => return Err(e.into()),
            }
        }
        let (ledger, peer) = crate::circle::local_ledger(root)?;
        let (config, _) = crate::state::State::open(&root.join("node"))?;
        let store = Store::open(&dir, &ledger, peer, false, config.participation)?;
        Ok(Self::Offline(api::router(store)))
    }

    async fn send(&self, req: Request<Body>) -> Result<Response<Body>> {
        let response = match self {
            Self::Daemon(file) => {
                let stream = UnixStream::connect(socket(file)).await?;
                let (mut sender, conn) = http1::handshake(TokioIo::new(stream)).await?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                sender.send_request(req).await?.map(Body::new)
            }
            Self::Offline(router) => router.clone().oneshot(req).await?,
        };
        let status = response.status();
        if !status.is_success() {
            let text = to_bytes(response.into_body(), 8192).await?;
            bail!("{status}: {}", String::from_utf8_lossy(&text));
        }
        Ok(response)
    }

    pub async fn json(&self, method: Method, url: &str, body: Value) -> Result<Value> {
        let body = if body.is_null() {
            Body::empty()
        } else {
            Body::from(serde_json::to_vec(&body)?)
        };
        self.data(method, url, "application/json", body).await
    }

    pub async fn upload(&self, method: Method, url: &str, file: &Path) -> Result<Value> {
        let body = if file == Path::new("-") {
            Body::from_stream(ReaderStream::new(tokio::io::stdin()))
        } else {
            Body::from_stream(ReaderStream::new(tokio::fs::File::open(file).await?))
        };
        self.data(method, url, "application/octet-stream", body)
            .await
    }

    async fn data(&self, method: Method, url: &str, mime: &str, body: Body) -> Result<Value> {
        let req = Request::builder()
            .method(method)
            .uri(url)
            .header(header::HOST, "vault")
            .header(header::CONTENT_TYPE, mime)
            .body(body)?;
        let reply = self.send(req).await?;
        let raw = to_bytes(reply.into_body(), 64 << 20).await?;
        Ok(serde_json::from_slice(&raw)?)
    }

    pub async fn download(
        &self,
        url: &str,
        range: Option<String>,
        out: Option<&Path>,
    ) -> Result<()> {
        let mut req = Request::get(url).header(header::HOST, "vault");
        if let Some(spec) = range {
            req = req.header(header::RANGE, format!("bytes={spec}"));
        }
        let response = self.send(req.body(Body::empty())?).await?;
        if let Some(path) = out.filter(|p| *p != Path::new("-")) {
            let dir = path
                .parent()
                .filter(|d| !d.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            let (file, temp) = tempfile::NamedTempFile::new_in(dir)?.into_parts();
            let mut file = tokio::fs::File::from_std(file);
            transfer(response, &mut file).await?;
            file.sync_all().await?;
            temp.persist_noclobber(path)
                .context("cannot publish output file")?;
            tokio::fs::File::open(dir).await?.sync_all().await?;
        } else {
            transfer(response, &mut tokio::io::stdout()).await?;
        }
        Ok(())
    }
}

async fn transfer(response: Response<Body>, out: &mut (impl AsyncWrite + Unpin)) -> Result<()> {
    let expected = response
        .headers()
        .get(header::CONTENT_LENGTH)
        .context("missing content length")?
        .to_str()?
        .parse::<u64>()?;
    // A partial response has the full object's ETag, so only complete
    // downloads can be checked against it.
    let digest = if response.status() == StatusCode::OK {
        let etag = response
            .headers()
            .get(header::ETAG)
            .context("missing blob hash")?
            .to_str()?;
        Some(blake3::Hash::from_hex(etag.trim_matches('"'))?)
    } else {
        None
    };
    let mut hasher = blake3::Hasher::new();
    let mut stream = response.into_body().into_data_stream();
    let mut count = 0;
    while let Some(part) = stream.try_next().await? {
        if digest.is_some() {
            hasher.update(&part);
        }
        out.write_all(&part).await?;
        count += part.len() as u64;
    }
    anyhow::ensure!(count == expected, "incomplete download");
    if let Some(hash) = digest {
        anyhow::ensure!(hasher.finalize() == hash, "blob hash mismatch");
    }
    out.flush().await?;
    Ok(())
}
