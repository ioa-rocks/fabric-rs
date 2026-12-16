//! Replicate only between pinned, live members with both read and host
//! authority. Refuse to vote across different known revocation histories.
use super::{FRAME, Host, VOTE, encode, mirror};
use crate::{auth, wire};
use anyhow::{Result, ensure};
use fabric_replica::ordered::{Reply, Request, Transport};
use futures::AsyncWriteExt;
use libp2p::{PeerId, Stream};
use std::time::Duration;
use tokio::time::timeout;

pub(super) struct Link<'a> {
    pub host: &'a Host,
    pub authority: [u8; 32],
}

impl Host {
    fn check(&self, peer: PeerId, authority: [u8; 32]) -> Result<()> {
        ensure!(self.voters.contains(&peer), "unlisted voter");
        self.net.check(peer)?;
        let ledger = self.net.snapshot();
        ensure!(
            authority == mirror::authority_digest(&ledger),
            "authority changed"
        );
        for id in [peer, self.net.local] {
            self.placement.authorize(&ledger, id)?;
        }
        Ok(())
    }

    pub(super) async fn vote(
        self: &std::sync::Arc<Self>,
        peer: PeerId,
        mut stream: Stream,
    ) -> Result<()> {
        let (authority, request): ([u8; 32], Request) =
            auth::decode(&wire::read(FRAME, &mut stream).await?)?;
        self.check(peer, authority)?;
        let mut db = self.db.clone().lock_owned().await;
        let host = self.clone();
        let reply = tokio::task::spawn_blocking(move || {
            host.check(peer, authority)?;
            db.receive(&peer.to_string(), request)
        })
        .await??;
        self.check(peer, authority)?;
        wire::write(FRAME, &mut stream, encode(&reply)?).await?;
        stream.close().await?;
        Ok(())
    }
}

impl Transport for Link<'_> {
    async fn call(&mut self, peer: &str, req: Request) -> Result<Option<Reply>> {
        let id = peer.parse()?;
        let raw = encode(&(self.authority, req))?;
        let exchange = async {
            self.host.check(id, self.authority)?;
            let mut stream = self.host.net.control.clone().open_stream(id, VOTE).await?;
            self.host.check(id, self.authority)?;
            wire::write(FRAME, &mut stream, raw).await?;
            let raw = wire::read(FRAME, &mut stream).await?;
            self.host.check(id, self.authority)?;
            auth::decode(&raw)
        };
        Ok(timeout(Duration::from_millis(1500), exchange)
            .await
            .ok()
            .and_then(Result::ok))
    }
}
