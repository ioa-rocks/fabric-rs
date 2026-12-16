//! Test-only pull protocol. The test pins both endpoints locally. No
//! listener, peer discovery or replication stream is added to fabric up.
use super::{Board, project};
use crate::{Config, Event, Node};
use anyhow::{Context, Result, ensure};
use fabric_replica::{Checkpoint, MAX_PAGE, Page};
use futures::{AsyncReadExt, AsyncWriteExt, StreamExt};
use libp2p::{PeerId, Stream, StreamProtocol, multiaddr::Protocol};
use std::time::Duration;

const PROTOCOL: StreamProtocol = StreamProtocol::new("/fabric/lab/replication/1");

fn endpoint(board: &Board, other: PeerId) -> Result<Node> {
    Node::new(
        board.journal.device.clone(),
        Config {
            members: [other].into(),
            ..Default::default()
        },
    )
}

async fn checkpoint(stream: &mut Stream) -> Result<Checkpoint> {
    let mut bytes = [0; Checkpoint::SIZE];
    stream.read_exact(&mut bytes).await?;
    Checkpoint::decode(bytes)
}

async fn serve(writer: &Board, peer: PeerId, mut stream: Stream) -> Result<()> {
    let after = checkpoint(&mut stream).await?;
    let db = &writer.journal.db;
    let page = writer.feed.page(db, &peer.to_string(), after)?;
    let bytes = page.encode();
    stream
        .write_all(&(bytes.len() as u32).to_be_bytes())
        .await?;
    stream.write_all(&bytes).await?;
    stream.flush().await?;
    let ack = checkpoint(&mut stream)
        .await
        .context("missing acknowledgment")
        .inspect_err(|_| {
            let _ = writer.feed.report_failure(db, "missing acknowledgment");
        })?;
    writer.feed.confirm(db, &peer.to_string(), &page, ack)
}

async fn pull(
    mirror: &mut Board,
    source: PeerId,
    mut stream: Stream,
    disconnect: bool,
) -> Result<()> {
    let db = &mut mirror.journal.db;
    let after = mirror.feed.status(db)?.local;
    stream.write_all(&after.encode()).await?;
    stream.flush().await?;
    let mut size = [0; 4];
    stream.read_exact(&mut size).await?;
    let size = u32::from_be_bytes(size) as usize;
    ensure!(size <= MAX_PAGE, "oversized page");
    let mut bytes = vec![0; size];
    stream.read_exact(&mut bytes).await?;
    let page = Page::decode(&bytes)?;
    let ack = mirror
        .feed
        .receive(db, &source.to_string(), &page, project)?;
    if !disconnect {
        stream.write_all(&ack.encode()).await?;
    }
    stream.close().await?;
    Ok(())
}

pub(super) async fn exchange(writer: &Board, mirror: &mut Board, disconnect: bool) -> Result<()> {
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut host = endpoint(writer, mirror.id())?;
        let mut guest = endpoint(mirror, writer.id())?;
        let mut incoming = host
            .swarm
            .behaviour()
            .streams
            .new_control()
            .accept(PROTOCOL)?;
        let mut client = guest.swarm.behaviour().streams.new_control();
        host.listen("/ip4/127.0.0.1/tcp/0".parse()?)?;
        loop {
            if let Event::NewListenAddr { address, .. } = host.next_event().await {
                guest.dial(address.with(Protocol::P2p(host.id())))?;
                break;
            }
        }
        loop {
            tokio::select! {
                _ = host.next_event() => {}
                event = guest.next_event() => {
                    if let Event::ConnectionEstablished {peer_id, ..} = event {
                        ensure!(peer_id == writer.id(), "unexpected writer");
                        break;
                    }
                }
            }
        }
        let source = writer.id();
        let destination = mirror.id();
        let server = async {
            let (peer, stream) = incoming.next().await.context("listener closed")?;
            ensure!(peer == destination, "unexpected destination");
            serve(writer, peer, stream).await
        };
        let receiver = async {
            let stream = client.open_stream(source, PROTOCOL).await?;
            pull(mirror, source, stream, disconnect).await
        };
        let transfer = futures::future::try_join(server, receiver);
        tokio::pin!(transfer);
        loop {
            tokio::select! {
                _ = host.next_event() => {}
                _ = guest.next_event() => {}
                result = &mut transfer => return result.map(|_| ()),
            }
        }
    })
    .await?
}
