use crate::socket;
use anyhow::{Result, ensure};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Request, body::Bytes, client::conn::http1};
use hyper_util::rt::TokioIo;
use serde::de::DeserializeOwned;
use std::{fs::File, path::Path};
use tokio::net::UnixStream;

pub(super) async fn get<T: DeserializeOwned>(dir: &Path, path: &str) -> Result<T> {
    exchange(dir, path, None).await
}

pub(super) async fn post<T: DeserializeOwned>(
    dir: &Path,
    path: &str,
    body: &serde_json::Value,
) -> Result<T> {
    exchange(dir, path, Some(serde_json::to_vec(body)?)).await
}

async fn exchange<T: DeserializeOwned>(dir: &Path, path: &str, body: Option<Vec<u8>>) -> Result<T> {
    let file = File::open(dir)?;
    let stream = UnixStream::connect(socket(&file)).await?;
    let (mut tx, conn) = http1::handshake(TokioIo::new(stream)).await?;
    tokio::spawn(conn);
    let req = Request::builder()
        .uri(path)
        .header("host", "localhost")
        .method(if body.is_some() { "POST" } else { "GET" })
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body.unwrap_or_default())))?;
    let response = tx.send_request(req).await?;
    let status = response.status();
    let data = Limited::new(response.into_body(), 8 << 20)
        .collect()
        .await
        .map_err(anyhow::Error::from_boxed)?
        .to_bytes();
    ensure!(
        status.is_success(),
        "HTTP {status}: {}",
        String::from_utf8_lossy(&data)
    );
    Ok(serde_json::from_slice(&data)?)
}
