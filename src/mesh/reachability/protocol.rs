//! AutoNAT v2 uses length-delimited protobuf messages. Offer one address
//! per request so a dial result always refers to one concrete endpoint.
use crate::wire;
use anyhow::{Context, Result, ensure};
use libp2p::{Multiaddr, Stream, StreamProtocol};
use prost::Message;

pub(super) const REQUEST: StreamProtocol = StreamProtocol::new("/libp2p/autonat/2/dial-request");
pub(super) const BACK: StreamProtocol = StreamProtocol::new("/libp2p/autonat/2/dial-back");
pub(super) const OK: u32 = 200;
pub(super) const FAILED: u32 = 100;
pub(super) const STREAM_ERROR: u32 = 101;
const MAX: usize = 4096;

#[derive(Message)]
struct Frame {
    #[prost(oneof = "Part", tags = "1, 2, 3, 4")]
    part: Option<Part>,
}

#[derive(prost::Oneof)]
enum Part {
    #[prost(message, tag = "1")]
    Request(Request),
    #[prost(message, tag = "2")]
    Response(Response),
    #[prost(message, tag = "3")]
    Challenge(Challenge),
    #[prost(message, tag = "4")]
    Data(Data),
}

#[derive(Message)]
pub(super) struct Request {
    #[prost(bytes = "vec", repeated, tag = "1")]
    pub addrs: Vec<Vec<u8>>,
    #[prost(fixed64, tag = "2")]
    pub nonce: u64,
}

#[derive(Message)]
struct Response {
    #[prost(uint32, tag = "1")]
    status: u32,
    #[prost(uint32, tag = "2")]
    index: u32,
    #[prost(uint32, tag = "3")]
    dial: u32,
}

#[derive(Message)]
struct Challenge {
    #[prost(uint32, tag = "1")]
    index: u32,
    #[prost(uint64, tag = "2")]
    size: u64,
}

#[derive(Message)]
struct Data {
    #[prost(bytes = "vec", tag = "1")]
    bytes: Vec<u8>,
}

#[derive(Message)]
pub(super) struct Callback {
    #[prost(fixed64, tag = "1")]
    pub nonce: u64,
}

async fn send(stream: &mut Stream, part: Part) -> Result<()> {
    wire::write(MAX, stream, Frame { part: Some(part) }.encode_to_vec()).await?;
    Ok(())
}

async fn receive(stream: &mut Stream) -> Result<Part> {
    let raw = wire::read(MAX, stream).await?;
    Frame::decode(raw.as_slice())?
        .part
        .context("missing AutoNAT message")
}

pub(super) async fn request(stream: &mut Stream, addr: &Multiaddr, nonce: u64) -> Result<u32> {
    send(
        stream,
        Part::Request(Request {
            addrs: vec![addr.to_vec()],
            nonce,
        }),
    )
    .await?;
    let mut part = receive(stream).await?;
    if let Part::Challenge(challenge) = part {
        ensure!(
            challenge.index == 0 && challenge.size <= 100_000,
            "invalid AutoNAT challenge"
        );
        let mut left = challenge.size as usize;
        while left > 0 {
            let len = left.min(4000);
            send(
                stream,
                Part::Data(Data {
                    bytes: vec![0; len],
                }),
            )
            .await?;
            left -= len;
        }
        part = receive(stream).await?;
    }
    let Part::Response(reply) = part else {
        anyhow::bail!("unexpected AutoNAT message")
    };
    ensure!(reply.status == OK && reply.index == 0, "AutoNAT refused");
    Ok(reply.dial)
}

pub(super) async fn read_request(stream: &mut Stream) -> Result<Request> {
    let Part::Request(request) = receive(stream).await? else {
        anyhow::bail!("expected dial request")
    };
    Ok(request)
}

pub(super) async fn respond(stream: &mut Stream, index: Option<usize>, dial: u32) -> Result<()> {
    send(
        stream,
        Part::Response(Response {
            status: if index.is_some() { OK } else { 101 }, // E_DIAL_REFUSED
            index: index.unwrap_or_default() as u32,
            dial,
        }),
    )
    .await
}
