//! Traverse only the paths covering this window. A parent authenticates
//! both child hashes. Only complete, authenticated groups reach the caller.
use super::{GROUP, Node};
use crate::vault::peer::IDLE;
use anyhow::{Result, ensure};
use futures::{AsyncRead, AsyncReadExt};
use std::ops::Range;
use tokio::time::timeout;

pub(crate) async fn read_exact(
    input: &mut (impl AsyncRead + Unpin),
    mut bytes: &mut [u8],
) -> Result<()> {
    while !bytes.is_empty() {
        let n = timeout(IDLE, input.read(bytes)).await??;
        ensure!(n != 0, "truncated Vault transfer");
        bytes = &mut bytes[n..];
    }
    Ok(())
}

pub(in crate::vault::peer) async fn receive(
    input: &mut (impl AsyncRead + Unpin),
    root: blake3::Hash,
    size: u64,
    range: Range<u64>,
    verified: &mut Vec<u8>,
) -> Result<()> {
    ensure!(
        size <= i64::MAX as u64 && range.end <= size,
        "invalid blob size"
    );
    ensure!(
        range.start.is_multiple_of(GROUP) && (range.end == size || range.end.is_multiple_of(GROUP)),
        "unaligned blob window"
    );
    if size == 0 {
        ensure!(
            range.start == 0 && root == blake3::hash(&[]),
            "false empty blob"
        );
        return Ok(());
    }
    ensure!(!range.is_empty(), "empty window on nonempty blob");
    let mut header = [0u8; 8];
    read_exact(input, &mut header).await?;
    ensure!(
        u64::from_le_bytes(header) == size,
        "wrong size in Bao proof"
    );

    let mut stack = vec![(Node::root(size), *root.as_bytes())];
    let mut group = vec![0; GROUP as usize];
    while let Some((node, expected)) = stack.pop() {
        if node.offset >= range.end || node.offset + node.span <= range.start {
            continue;
        }
        if node.span <= GROUP {
            let bytes = &mut group[..node.span as usize];
            read_exact(input, bytes).await?;
            ensure!(
                node.leaf(bytes) == expected,
                "invalid Bao group at {}",
                node.offset
            );
            verified.extend_from_slice(bytes);
        } else {
            let mut left = [0; 32];
            let mut right = [0; 32];
            read_exact(input, &mut left).await?;
            read_exact(input, &mut right).await?;
            ensure!(node.parent(&left, &right) == expected, "invalid Bao proof");
            let (a, b) = node.children();
            stack.push((b, right));
            stack.push((a, left));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::{blob::Blobs, peer::bao::Slice};
    use std::fs::{self, File};

    #[tokio::test]
    async fn corrupt_or_truncated_proofs_preserve_only_verified_groups() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let blobs = Blobs::open(&dir.path().join("blobs"))?;
        let n = GROUP as usize;
        for size in [1, n, n + 5, 3 * n, 17 * n + 337] {
            let data: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            let root = blake3::hash(&data);
            let hash = root.to_hex();
            let path = blobs.path(&hash)?;
            fs::write(&path, &data)?;
            let size = size as u64;
            for start in [0, (size - 1) / GROUP * GROUP] {
                let mut wire = vec![];
                Slice::open(File::open(&path)?, &blobs, &hash)?.write(start..size, &mut wire)?;
                let mut good = vec![];
                receive(&mut &wire[..], root, size, start..size, &mut good).await?;
                assert_eq!(good, data[start as usize..]);
                for index in [0, 8, wire.len() - 1] {
                    let mut changed = wire.clone();
                    changed[index] ^= 1;
                    let mut prefix = vec![];
                    assert!(
                        receive(&mut &changed[..], root, size, start..size, &mut prefix)
                            .await
                            .is_err()
                    );
                    assert_eq!(prefix, good[..prefix.len()]);
                    assert!(prefix.len() < good.len() && prefix.len() % n == 0);
                }
                wire.pop();
                let mut prefix = vec![];
                assert!(
                    receive(&mut &wire[..], root, size, start..size, &mut prefix)
                        .await
                        .is_err()
                );
                assert_eq!(prefix.len(), (good.len() - 1) / n * n);
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn empty_response_must_match_the_empty_hash() -> Result<()> {
        let mut output = vec![];
        receive(&mut &[][..], blake3::hash(b""), 0, 0..0, &mut output).await?;
        assert!(
            receive(&mut &[][..], blake3::hash(b"x"), 0, 0..0, &mut output)
                .await
                .is_err()
        );
        Ok(())
    }
}
