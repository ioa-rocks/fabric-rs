//! One peer request. A v3 proof authenticates each group independently.
//! Only fall back to v2 on failed protocol negotiation. No bytes from a
//! v2 response are usable until the entire file has been verified.
use super::{Target, partial::Available};
use crate::vault::{
    blob::Blobs,
    encode,
    peer::{Header, IDLE, bao},
};
use anyhow::{Context, Result, ensure};
use futures::{AsyncRead, AsyncReadExt, AsyncWriteExt, io::BufReader};
use libp2p::{PeerId, Stream, StreamProtocol};
use libp2p_stream::{Control, OpenStreamError};
use serde::Serialize;
use std::{ops::Range, time::Duration};
use tokio::{io::AsyncWriteExt as TokioWriteExt, time::timeout};

const OPEN: Duration = Duration::from_secs(30);
const FIRST: Duration = Duration::from_secs(900);

#[derive(Serialize)]
struct Request<'a> {
    bucket: &'a str,
    hash: &'a str,
    offset: u64,
    length: u64,
}

// The CBOR header and the proof often arrive in the same packet.
// Read exactly one small map and keep buffered bytes for the payload.
async fn header(input: &mut (impl AsyncRead + Unpin)) -> Result<Header> {
    let mut raw = [0; 256];
    for i in 0..raw.len() {
        input.read_exact(&mut raw[i..=i]).await?;
        match minicbor::Decoder::new(&raw[..=i]).skip() {
            Ok(()) => return crate::auth::decode(&raw[..=i]),
            Err(e) if e.is_end_of_input() => (),
            Err(e) => return Err(e.into()),
        }
    }
    anyhow::bail!("oversized blob header")
}

pub(super) enum Download {
    Groups {
        size: u64,
        bytes: Vec<u8>,
    },
    Whole {
        file: tempfile::NamedTempFile,
        size: u64,
    },
}

impl Download {
    pub fn save(
        self,
        partial: super::partial::Partial,
        blobs: &Blobs,
        hash: &str,
        start: u64,
    ) -> Result<Available> {
        match self {
            Self::Groups { size, bytes } => partial.append(blobs, hash, size, start, &bytes),
            Self::Whole { file, size } => {
                blobs.publish(file.path(), hash)?;
                super::partial::Partial::discard(blobs, hash)?;
                let (file, _) = file.into_parts();
                Ok(Available {
                    file,
                    end: size,
                    size,
                })
            }
        }
    }
}

pub(super) async fn fetch(
    mut control: Control,
    peer: PeerId,
    target: &Target,
    known: Option<u64>,
    range: Range<u64>,
    blobs: &Blobs,
) -> Result<Download> {
    let (mut stream, legacy) = match timeout(
        OPEN,
        control.open_stream(peer, StreamProtocol::new("/vault/blob/3")),
    )
    .await?
    {
        Ok(stream) => (stream, false),
        Err(OpenStreamError::UnsupportedProtocol(_)) => (
            timeout(
                OPEN,
                control.open_stream(peer, StreamProtocol::new("/vault/blob/2")),
            )
            .await??,
            true,
        ),
        Err(e) => return Err(e.into()),
    };
    let request = Request {
        bucket: &target.bucket,
        hash: &target.hash,
        offset: if legacy { 0 } else { range.start },
        length: if legacy { 0 } else { range.end - range.start },
    };
    timeout(IDLE, stream.write_all(&encode(&request)?)).await??;
    timeout(IDLE, stream.flush()).await??;
    let mut input = BufReader::with_capacity(64 * 1024, stream);
    let Header { found, size } = timeout(FIRST, header(&mut input)).await??;
    ensure!(found, "not held by peer");
    ensure!(
        size <= i64::MAX as u64 && known.is_none_or(|v| v == size),
        "unexpected blob size"
    );
    let root = blake3::Hash::from_hex(&target.hash)?;
    ensure!(
        (size == 0) == (root == blake3::hash(&[])),
        "empty blob mismatch"
    );
    ensure!(
        size == 0 && range.start == 0 || range.start < size,
        "peer range past end"
    );
    if legacy {
        return whole(input, blobs, root, size).await;
    }
    let window = range.start..range.end.min(size);
    let mut bytes = Vec::with_capacity((window.end - window.start) as usize);
    let result = bao::receive(&mut input, root, size, window, &mut bytes).await;
    // A broken stream can still contribute its verified prefix.
    if bytes.is_empty() {
        result?;
    }
    Ok(Download::Groups { size, bytes })
}

async fn whole(
    mut input: BufReader<Stream>,
    blobs: &Blobs,
    root: blake3::Hash,
    size: u64,
) -> Result<Download> {
    let file = tempfile::NamedTempFile::new_in(&blobs.root)?;
    let mut out = tokio::fs::File::from_std(file.reopen()?);
    let mut left = size;
    let mut h = blake3::Hasher::new();
    let mut buf = vec![0; 64 * 1024];
    while left > 0 {
        let n = left.min(buf.len() as u64) as usize;
        let read = timeout(IDLE, input.read(&mut buf[..n])).await??;
        ensure!(read != 0, "short whole blob");
        h.update(&buf[..read]);
        out.write_all(&buf[..read]).await?;
        left -= read as u64;
    }
    ensure!(h.finalize() == root, "whole blob hash mismatch");
    out.flush().await?;
    out.sync_all().await.context("syncing received blob")?;
    Ok(Download::Whole { file, size })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn coalesced_header_leaves_payload_in_the_reader() -> Result<()> {
        let mut bytes = encode(&Header {
            found: true,
            size: 30,
        })?;
        bytes.extend([7; 30]);
        let mut input = BufReader::new(&bytes[..]);
        let h = header(&mut input).await?;
        assert!(h.found && h.size == 30);
        let mut tail = vec![];
        input.read_to_end(&mut tail).await?;
        assert_eq!(tail, vec![7; 30]);
        Ok(())
    }
}
