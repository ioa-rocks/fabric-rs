//! Bounded requests to one running Rust Fabric circle with device authority.
//! Only control sockets are opened. No keys or node configuration are needed.
mod board;
pub use board::{BoardPage, BoardPost, BoardReader, Publication, PublishReceipt};
pub mod control;
mod http;
mod model;
pub use model::*;

use anyhow::Result;
use std::{
    fs::File,
    os::fd::AsRawFd,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::time::timeout;

// Keep the path short even for workspaces beyond sockaddr_un's limit.
pub fn socket(dir: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}/control.sock", dir.as_raw_fd()))
}

#[derive(Clone, Debug)]
pub struct Client(PathBuf);

impl Client {
    pub fn new(workspace: impl Into<PathBuf>) -> Self {
        Self(workspace.into())
    }

    pub fn workspace(&self) -> &Path {
        &self.0
    }

    pub async fn status(&self) -> Result<Node> {
        let json = timeout(
            Duration::from_secs(3),
            control::call(&self.0, control::Request::Status),
        )
        .await??;
        Node::parse(&json)
    }

    pub async fn buckets(&self) -> Result<Vec<Bucket>> {
        let dir = self.0.join("store/vault");
        let mut items: Vec<Bucket> =
            timeout(Duration::from_secs(6), http::get(&dir, "/v0/buckets")).await??;
        items.sort_by(|a, b| (&a.name, &a.id).cmp(&(&b.name, &b.id)));
        Ok(items)
    }

    pub async fn astral(&self) -> Result<Astral> {
        let dir = self.0.join("store/astral");
        timeout(Duration::from_secs(4), http::get(&dir, "/v0/status")).await?
    }
}
