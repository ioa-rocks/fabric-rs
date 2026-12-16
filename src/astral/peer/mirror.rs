//! One writer-initiated page per stream. A receiver only discloses a
//! checkpoint for its locally pinned source. No registry advertisements.
use super::{IncomingStreams, Network, PeerId, Stream};
use crate::wire::{read, write};
use anyhow::{Result, ensure};
use fabric_replica::{Checkpoint, MAX_PAGE, Page};
use futures::{AsyncWriteExt, StreamExt, stream};
use libp2p::StreamProtocol;
use std::time::Duration;
use tokio::{task::JoinSet, time::timeout};

pub(super) const PROTOCOL: StreamProtocol = StreamProtocol::new("/astral/mirror/1");
const SESSION: usize = 65;
const DEADLINE: Duration = Duration::from_secs(10);

async fn checkpoint(stream: &mut Stream) -> Result<Checkpoint> {
    let raw = read(Checkpoint::SIZE, stream).await?;
    ensure!(raw.len() == Checkpoint::SIZE, "short checkpoint");
    Checkpoint::decode(raw.as_slice().try_into()?)
}

impl Network {
    pub(super) async fn push_mirrors(self) {
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let pending = match self.db.submit(|db, _, _| db.pending_mirrors()).await {
                Ok(list) => list,
                Err(e) => {
                    eprintln!("Astral mirror scan: {e}");
                    continue;
                }
            };
            stream::iter(pending)
                .for_each_concurrent(4, |(id, peer)| self.try_push(id, peer))
                .await;
        }
    }

    async fn try_push(&self, id: String, peer: PeerId) {
        let transfer = self.push_page(id.clone(), peer);
        let reason = match timeout(DEADLINE, transfer).await {
            Ok(Ok(())) => return,
            Err(_) => "mirror transfer timed out",
            Ok(Err(_)) if !self.links.borrow().contains(&peer) => "mirror offline",
            Ok(Err(_)) => "transfer failed, check session, permissions and receiver quota",
        };
        let _ = self
            .db
            .submit(move |db, _, _| db.mirror_failed(&id, reason))
            .await;
    }

    async fn push_page(&self, id: String, peer: PeerId) -> Result<()> {
        self.check(peer)?;
        let session = id.clone();
        self.db
            .submit(move |db, l, t| db.mirror_checkpoint(l, t, &session, peer, true))
            .await?;
        let mut stream = self.control.clone().open_stream(peer, PROTOCOL).await?;
        self.check(peer)?;
        write(SESSION, &mut stream, id.as_bytes().to_vec()).await?;
        let after = checkpoint(&mut stream).await?;
        self.check(peer)?;
        let session = id.clone();
        let page = self
            .db
            .submit(move |db, l, t| db.mirror_page(l, t, &session, peer, after))
            .await?;
        self.check(peer)?;
        write(MAX_PAGE, &mut stream, page.encode()).await?;
        let ack = checkpoint(&mut stream).await?;
        self.check(peer)?;
        self.db
            .submit(move |db, l, t| db.confirm_mirror(l, t, &id, peer, (page, ack)))
            .await
    }

    pub(super) async fn listen_mirrors(self, mut incoming: IncomingStreams) {
        let mut jobs = JoinSet::new();
        loop {
            tokio::select! {
                next = incoming.next() => {
                    let Some((peer, stream)) = next else { break };
                    if jobs.len() >= 8 || self.check(peer).is_err() { continue }
                    let net = self.clone();
                    jobs.spawn(async move {
                        let _ = timeout(DEADLINE, net.receive_page(peer, stream)).await;
                    });
                }
                _ = jobs.join_next(), if !jobs.is_empty() => {}
            }
        }
    }

    async fn receive_page(&self, peer: PeerId, mut stream: Stream) -> Result<()> {
        let id = String::from_utf8(read(SESSION, &mut stream).await?)?;
        self.check(peer)?;
        let session = id.clone();
        let point = self
            .db
            .submit(move |db, l, t| db.mirror_checkpoint(l, t, &session, peer, false))
            .await?;
        write(Checkpoint::SIZE, &mut stream, point.encode().to_vec()).await?;
        let page = Page::decode(&read(MAX_PAGE, &mut stream).await?)?;
        self.check(peer)?;
        let ack = self
            .db
            .submit(move |db, l, t| db.apply_mirror(l, t, &id, peer, page))
            .await?;
        write(Checkpoint::SIZE, &mut stream, ack.encode().to_vec()).await?;
        stream.close().await?;
        Ok(())
    }
}
