//! Framed JSON used by the native Fabric control socket and CLI.
use crate::socket;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{fs::File, path::Path, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    time::timeout,
};

const MAX_FRAME: usize = 1 << 20;
pub const DEADLINE: Duration = Duration::from_secs(12);

#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    Status,
    Graph { json: bool },
    Queue { peer: Option<String>, body: String },
}
pub type Response = Result<String, String>;

pub async fn read<T: DeserializeOwned>(stream: &mut UnixStream) -> Result<T> {
    let len = stream.read_u32().await? as usize;
    ensure!(len <= MAX_FRAME, "oversized control message");
    let mut bytes = vec![0; len];
    stream.read_exact(&mut bytes).await?;
    Ok(serde_json::from_slice(&bytes)?)
}

pub async fn write(stream: &mut UnixStream, value: impl Serialize) -> Result<()> {
    let bytes = serde_json::to_vec(&value)?;
    ensure!(bytes.len() <= MAX_FRAME, "oversized control message");
    stream.write_u32(bytes.len() as u32).await?;
    stream.write_all(&bytes).await?;
    Ok(())
}

pub async fn call(state: &Path, request: Request) -> Result<String> {
    let dir = File::open(state.join("store")).context("start the node with up first")?;
    timeout(DEADLINE, async {
        let mut stream = UnixStream::connect(socket(&dir))
            .await
            .context("connecting to local node")?;
        write(&mut stream, request).await?;
        read::<Response>(&mut stream)
            .await?
            .map_err(anyhow::Error::msg)
    })
    .await?
}
