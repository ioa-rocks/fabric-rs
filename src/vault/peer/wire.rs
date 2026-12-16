//! The Go protocol sends one CBOR request without a length prefix and
//! waits for a response without closing its write half.
use crate::auth;
use anyhow::{Result, ensure};
use futures::{AsyncRead, AsyncReadExt};
use serde::de::DeserializeOwned;

pub(super) async fn request<T: DeserializeOwned>(
    stream: &mut (impl AsyncRead + Unpin),
) -> Result<T> {
    read(stream, 32 * 1024).await
}

// Scan definite CBOR containers incrementally. Only an unfinished scalar
// is retried after a read, never a whole large bucket snapshot.
pub(super) async fn read<T: DeserializeOwned>(
    stream: &mut (impl AsyncRead + Unpin),
    max: usize,
) -> Result<T> {
    use minicbor::{Decoder, data::Type};
    let mut input = Vec::new();
    let mut buf = [0; 16 * 1024];
    let mut position = 0;
    let mut pending = 1u64;
    loop {
        let n = stream.read(&mut buf).await?;
        ensure!(n != 0, "truncated request");
        ensure!(input.len() + n <= max, "oversized request");
        input.extend_from_slice(&buf[..n]);
        let mut dec = Decoder::new(&input);
        dec.set_position(position);
        while pending > 0 && dec.position() < input.len() {
            let children = match dec.datatype()? {
                Type::Array => dec.array().map(|n| n.unwrap_or(u64::MAX)),
                Type::Map => dec.map().map(|n| n.unwrap_or(u64::MAX).saturating_mul(2)),
                Type::MapIndef
                | Type::ArrayIndef
                | Type::StringIndef
                | Type::BytesIndef
                | Type::Break
                | Type::Tag => anyhow::bail!("invalid CBOR in Vault message"),
                _ => dec.skip().map(|_| 0),
            };
            match children {
                Ok(n) => {
                    pending = (pending - 1).saturating_add(n);
                    ensure!(pending <= max as u64, "oversized CBOR container");
                    position = dec.position();
                }
                Err(e) if e.is_end_of_input() => break,
                Err(e) => return Err(e.into()),
            }
        }
        if pending == 0 {
            return auth::decode(&input);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn reads_one_bounded_request() {
        let input = serde_bytes::ByteBuf::from(vec![1; 8192]);
        let mut raw = crate::vault::encode(&input).unwrap();
        let got: serde_bytes::ByteBuf = request(&mut &raw[..]).await.unwrap();
        assert_eq!(got, input);
        raw.pop();
        assert!(
            request::<serde_bytes::ByteBuf>(&mut &raw[..])
                .await
                .is_err()
        );
        let raw = crate::vault::encode(&serde_bytes::ByteBuf::from(vec![0; 32768])).unwrap();
        assert!(
            request::<serde_bytes::ByteBuf>(&mut &raw[..])
                .await
                .is_err()
        );
    }
}
