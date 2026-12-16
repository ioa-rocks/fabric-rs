//! A bounded channel lets the disk reader block without blocking the
//! swarm. Closing the stream also releases a blocked disk reader.
use super::{Header, IDLE, Network, bao::Slice, encode, wire};
use anyhow::{Result, ensure};
use futures::AsyncWriteExt;
use libp2p::{PeerId, Stream};
use serde::Deserialize;
use std::{
    fs::File,
    io::{self, BufWriter, Write},
    time::Duration,
};
use tokio::{sync::mpsc, time::timeout};

#[derive(Deserialize)]
struct Request {
    bucket: String,
    hash: String,
    #[serde(default)]
    offset: i64,
    #[serde(default)]
    length: i64,
}

enum Source {
    Whole(File),
    Range(Slice),
}

struct Chunks(mpsc::Sender<Vec<u8>>);

impl Write for Chunks {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0
            .blocking_send(buf.to_vec())
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Network {
    async fn source(&self, peer: PeerId, req: &Request, ranged: bool) -> Result<(Source, u64)> {
        ensure!(req.offset >= 0 && req.length >= 0, "negative range");
        let id = req.bucket.clone();
        let hash = req.hash.clone();
        let (file, blobs) = self
            .store
            .run(move |s| s.open_shared(peer, &id, &hash))
            .await?;
        let hash = req.hash.clone();
        tokio::task::spawn_blocking(move || {
            let size = file.metadata()?.len();
            let source = if ranged {
                Source::Range(Slice::open(file, &blobs, &hash)?)
            } else {
                Source::Whole(file)
            };
            Ok((source, size))
        })
        .await?
    }

    pub(super) async fn serve(
        &self,
        peer: PeerId,
        stream: &mut Stream,
        ranged: bool,
    ) -> Result<()> {
        let req: Request = timeout(Duration::from_secs(30), wire::request(stream)).await??;
        let Ok((source, size)) = self.source(peer, &req, ranged).await else {
            let reply = encode(&Header {
                found: false,
                size: 0,
            })?;
            timeout(IDLE, stream.write_all(&reply)).await??;
            return Ok(());
        };
        // Tree construction can take time. Recheck scope before the first byte.
        ensure!(self.links.borrow().contains(&peer), "disconnected");
        let mut changes = self.store.changes();
        let check = || {
            let id = req.bucket.clone();
            let hash = req.hash.clone();
            self.store
                .run(move |s| s.open_shared(peer, &id, &hash).map(drop))
        };
        check().await?;
        let mut checked = std::time::Instant::now();
        let reply = encode(&Header { found: true, size })?;
        timeout(IDLE, stream.write_all(&reply)).await??;
        let start = req.offset as u64;
        let end = if req.length == 0 {
            size
        } else {
            size.min(start.saturating_add(req.length as u64))
        };
        let (tx, mut rx) = mpsc::channel(4);
        let writer = tokio::task::spawn_blocking(move || -> Result<()> {
            let mut out = BufWriter::with_capacity(64 * 1024, Chunks(tx));
            match source {
                Source::Whole(mut file) => {
                    io::copy(&mut file, &mut out)?;
                    out.flush()?;
                }
                Source::Range(slice) => slice.write(start..end, out)?,
            }
            Ok(())
        });
        while let Some(bytes) = rx.recv().await {
            // Long streams must also observe live withdrawals and expiry.
            if changes.has_changed()? || checked.elapsed() >= Duration::from_secs(1) {
                changes.borrow_and_update();
                ensure!(self.links.borrow().contains(&peer), "disconnected");
                check().await?;
                checked = std::time::Instant::now();
            }
            timeout(IDLE, stream.write_all(&bytes)).await??;
        }
        writer.await??;
        Ok(())
    }
}
