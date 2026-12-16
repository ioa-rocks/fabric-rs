//! Fabric uvarint framing. Each stream protocol sets its own maximum size.
use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use libp2p::{
    StreamProtocol,
    request_response::{self as rr, Codec},
};
use std::{io, time::Duration};

pub(crate) const MAX_SYNC: usize = 1 << 20;
pub(crate) const MAX_HELLO: usize = 64 * 1024;

pub(crate) fn protocol(name: &'static str) -> rr::Behaviour<Frames> {
    frames(name, rr::ProtocolSupport::Full)
}

pub(crate) fn outbound(name: &'static str) -> rr::Behaviour<Frames> {
    frames(name, rr::ProtocolSupport::Outbound)
}

fn frames(name: &'static str, support: rr::ProtocolSupport) -> rr::Behaviour<Frames> {
    rr::Behaviour::new(
        [(StreamProtocol::new(name), support)],
        rr::Config::default()
            .with_request_timeout(Duration::from_secs(8))
            .with_max_concurrent_streams(8),
    )
}

fn limit(protocol: &StreamProtocol) -> usize {
    match protocol.as_ref() {
        "/fabric/sync/2" => MAX_SYNC,
        "/fabric/join/1" => 16 * 1024,
        _ => MAX_HELLO,
    }
}

#[derive(Clone, Default)]
pub struct Frames;

pub(crate) async fn read(max: usize, io: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let len = unsigned_varint::aio::read_usize(&mut *io)
        .await
        .map_err(io::Error::other)?;
    if len > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "oversized frame",
        ));
    }
    let mut raw = vec![0; len];
    io.read_exact(&mut raw).await?;
    Ok(raw)
}

pub(crate) async fn write(
    max: usize,
    io: &mut (impl AsyncWrite + Unpin),
    raw: Vec<u8>,
) -> io::Result<()> {
    if raw.len() > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "oversized frame",
        ));
    }
    let mut size = unsigned_varint::encode::usize_buffer();
    io.write_all(unsigned_varint::encode::usize(raw.len(), &mut size))
        .await?;
    io.write_all(&raw).await?;
    io.flush().await
}

impl Codec for Frames {
    type Protocol = StreamProtocol;
    type Request = Vec<u8>;
    type Response = Vec<u8>;

    async fn read_request<T: AsyncRead + Unpin + Send>(
        &mut self,
        protocol: &StreamProtocol,
        io: &mut T,
    ) -> io::Result<Vec<u8>> {
        read(limit(protocol), io).await
    }
    async fn read_response<T: AsyncRead + Unpin + Send>(
        &mut self,
        protocol: &StreamProtocol,
        io: &mut T,
    ) -> io::Result<Vec<u8>> {
        read(limit(protocol), io).await
    }
    async fn write_request<T: AsyncWrite + Unpin + Send>(
        &mut self,
        protocol: &StreamProtocol,
        io: &mut T,
        data: Vec<u8>,
    ) -> io::Result<()> {
        write(limit(protocol), io, data).await
    }
    async fn write_response<T: AsyncWrite + Unpin + Send>(
        &mut self,
        protocol: &StreamProtocol,
        io: &mut T,
        data: Vec<u8>,
    ) -> io::Result<()> {
        write(limit(protocol), io, data).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn reads_exactly_one_length_delimited_frame() {
        let mut bytes = Vec::new();
        write(MAX_HELLO, &mut bytes, vec![7; MAX_HELLO])
            .await
            .unwrap();
        write(MAX_HELLO, &mut bytes, vec![42]).await.unwrap();
        let mut input = bytes.as_slice();
        assert_eq!(
            read(MAX_HELLO, &mut input).await.unwrap(),
            vec![7; MAX_HELLO]
        );
        assert_eq!(read(MAX_HELLO, &mut input).await.unwrap(), vec![42]);
        assert!(input.is_empty());
    }

    #[tokio::test]
    async fn rejects_oversized_length_before_reading_body() {
        let mut size = unsigned_varint::encode::usize_buffer();
        let mut header = unsigned_varint::encode::usize(MAX_HELLO + 1, &mut size);
        assert_eq!(
            read(MAX_HELLO, &mut header).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert!(read(MAX_HELLO, &mut &[5, 1][..]).await.is_err());
    }
}
