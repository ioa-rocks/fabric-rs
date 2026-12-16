//! A positive result needs both the pin's reply and a fresh connection
//! returning the nonce on the matching transport. Timeouts stay unknown.
use super::protocol::{self, Callback};
use crate::{gate::direct_ip, wire};
use anyhow::{Result, ensure};
use futures::AsyncWriteExt;
use libp2p::{Multiaddr, PeerId, Stream, core::ConnectedPoint, swarm::ConnectionId};
use libp2p_stream::Control;
use prost::Message;
use std::{
    collections::BTreeMap,
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::time::{Instant, timeout};

/// Drop a verdict when the direct connection that supplied this
/// observation disappears, even if the same pin immediately reconnects.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Oracle {
    pub peer: PeerId,
    pub source: IpAddr,
    pub connection: ConnectionId,
}

#[derive(Default)]
pub(in crate::mesh) struct Client {
    pub(super) candidates: BTreeMap<Multiaddr, Oracle>,
    results: BTreeMap<Multiaddr, Observation>,
    next: Option<Instant>,
    pending: Option<Attempt>,
}

struct Observation {
    server: Oracle,
    result: Option<bool>,
    expires: Instant,
}

struct Attempt {
    addr: Multiaddr,
    server: Oracle,
    nonce: u64,
    received: Arc<AtomicBool>,
}

impl Client {
    pub fn start(
        &mut self,
        mut control: Control,
    ) -> Option<impl Future<Output = Option<bool>> + use<>> {
        let now = Instant::now();
        self.results.retain(|addr, obs| {
            obs.expires > now && self.candidates.get(addr) == Some(&obs.server)
        });
        if self.pending.is_some() || self.next.is_some_and(|at| at > now) {
            return None;
        }
        let (addr, &server) = self
            .candidates
            .iter()
            .find(|(addr, _)| !self.results.contains_key(*addr))?;
        let addr = addr.clone();
        let nonce = getrandom::u64().ok()?;
        let received = Arc::new(AtomicBool::new(false));
        self.pending = Some(Attempt {
            server,
            addr: addr.clone(),
            nonce,
            received: received.clone(),
        });
        self.next = Some(now + Duration::from_secs(5));
        Some(async move {
            timeout(Duration::from_secs(15), async {
                let mut stream = control
                    .open_stream(server.peer, protocol::REQUEST)
                    .await
                    .ok()?;
                let status = protocol::request(&mut stream, &addr, nonce).await.ok()?;
                verdict(status, received.load(Ordering::Acquire))
            })
            .await
            .ok()
            .flatten()
        })
    }

    pub fn finish(&mut self, result: Option<bool>) {
        let Some(request) = self.pending.take() else {
            return;
        };
        if self.candidates.get(&request.addr) == Some(&request.server) {
            let ttl = if result.is_some() { 300 } else { 60 };
            self.results.insert(
                request.addr,
                Observation {
                    server: request.server,
                    result,
                    expires: Instant::now() + Duration::from_secs(ttl),
                },
            );
        }
    }

    pub fn matches(&self, endpoint: &ConnectedPoint) -> bool {
        let Some(pending) = &self.pending else {
            return false;
        };
        let ConnectedPoint::Listener {
            local_addr,
            send_back_addr,
        } = endpoint
        else {
            return false;
        };
        direct_ip(local_addr)
            .zip(direct_ip(&pending.addr))
            .is_some_and(|(a, b)| a.is_ipv4() == b.is_ipv4())
            && direct_ip(send_back_addr) == Some(pending.server.source)
            && local_addr.iter().skip(1).eq(pending.addr.iter().skip(1))
    }

    pub fn accept(&self, mut stream: Stream) -> Option<impl Future<Output = Result<()>> + use<>> {
        let pending = self.pending.as_ref()?;
        let nonce = pending.nonce;
        let received = pending.received.clone();
        Some(async move {
            let raw = wire::read(64, &mut stream).await?;
            ensure!(
                Callback::decode(raw.as_slice())?.nonce == nonce,
                "incorrect dial-back nonce"
            );
            received.store(true, Ordering::Release);
            wire::write(64, &mut stream, vec![]).await?;
            stream.close().await?;
            Ok(())
        })
    }

    pub fn addresses(&self, result: Option<bool>) -> Vec<String> {
        self.candidates
            .keys()
            .filter(|addr| self.results.get(*addr).and_then(|o| o.result) == result)
            .map(ToString::to_string)
            .collect()
    }
}

fn verdict(status: u32, received: bool) -> Option<bool> {
    match (status, received) {
        (protocol::OK | protocol::STREAM_ERROR, true) => Some(true),
        (protocol::FAILED, false) => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_reply_alone_cannot_confirm_an_address() {
        assert_eq!(verdict(protocol::OK, false), None);
        assert_eq!(verdict(protocol::OK, true), Some(true));
        assert_eq!(verdict(protocol::FAILED, false), Some(false));
        assert_eq!(verdict(protocol::STREAM_ERROR, false), None);
        assert_eq!(verdict(protocol::FAILED, true), None);
    }
}
