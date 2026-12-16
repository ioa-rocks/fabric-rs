//! Membership handshakes and full-state exchanges over verified connections.
use super::{
    Mesh,
    addresses::{Book, Cached},
    ledger::CircleSet,
};
use crate::{
    auth,
    authority::{Chain, history::Retired},
    wire,
};
use anyhow::{Result, ensure};
use libp2p::{
    PeerId,
    request_response::{self as rr, Message},
    swarm::ConnectionId,
};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;

#[derive(Serialize, Deserialize)]
struct Sync {
    #[serde(default)]
    c: Vec<CircleSet>,
    #[serde(default)]
    records: Vec<ByteBuf>,
}

impl Mesh {
    fn payload(&self, now: u64) -> Result<Vec<u8>> {
        let records = self
            .store
            .ledger
            .live(now)
            .keys()
            .filter_map(|p| self.store.book.envelope(p, now))
            .collect();
        let mut bytes = Vec::new();
        ciborium::into_writer(
            &Sync {
                c: vec![self.store.ledger.export()],
                records,
            },
            &mut bytes,
        )?;
        ensure!(
            bytes.len() <= wire::MAX_SYNC,
            "circle exceeds sync frame limit"
        );
        Ok(bytes)
    }

    pub(super) fn exchange(&mut self, peer: PeerId, now: u64) -> Result<()> {
        let payload = self.payload(now)?;
        self.node
            .swarm
            .behaviour_mut()
            .sync
            .as_mut()
            .unwrap()
            .send_request(&peer, payload);
        Ok(())
    }

    fn ingest(&mut self, packet: Sync, now: u64) -> Result<()> {
        let mut dirty = false;
        for set in packet.c {
            if set.did != self.store.ledger.root {
                continue;
            }
            dirty |= self.store.learn_history(&set.h);
            for raw in set.r {
                if let Ok(fresh) = self.store.ledger.revoke(raw) {
                    dirty |= fresh;
                }
            }
            for raw in set.a {
                if let Ok(member) = self.store.ledger.admission(&raw) {
                    dirty |= self.store.ledger.admit(member, raw);
                }
            }
        }
        let members = self.store.ledger.live(now);
        for raw in packet.records {
            if raw.len() > 16 * 1024 {
                continue;
            }
            let Ok(record) = Book::parse(&raw) else {
                continue;
            };
            let peer = record.peer_id();
            if peer == self.store.local || !members.contains_key(&peer) {
                continue;
            }
            if record.seq() > self.store.book.sequence(&peer) {
                self.retry.remove(&peer);
            }
            dirty |= self.store.book.insert(record, Cached { raw, seen: now });
        }
        self.commit(dirty, now)
    }

    pub(super) fn handshake(
        &mut self,
        peer: PeerId,
        id: ConnectionId,
        message: Message<Vec<u8>, Vec<u8>>,
        now: u64,
    ) -> Result<()> {
        let (bytes, reply) = split(message);
        let Ok(hello) = auth::decode::<auth::Hello>(&bytes) else {
            self.node.swarm.close_connection(id);
            return Ok(());
        };
        let mut dirty = self.store.learn_history(&hello.h);
        let mut valid = true;
        for raw in hello.r {
            match self.store.ledger.revoke(raw) {
                Ok(fresh) => dirty |= fresh,
                Err(_) => valid = false,
            }
        }
        let mut proved = false;
        let mut retired = false;
        for raw in hello.a {
            let ledger = &mut self.store.ledger;
            match ledger.admission(&raw) {
                Ok(m) if m.peer == peer => {
                    proved |= ledger.accepts(&m, now);
                    dirty |= ledger.admit(m, raw);
                }
                Err(e) if e.is::<Retired>() && reply.is_some() && !retired => {
                    // Only disclose a handover to the device that holds
                    // the old admission, never to an arbitrary caller.
                    retired = Chain::verify(&raw, &ledger.root).is_ok_and(|chain| {
                        chain.leaf().peer == peer
                            && chain.allows(&ledger.root, "role", "member", "member")
                    });
                }
                _ => {}
            }
        }
        self.commit(dirty, now)?;
        if !valid || !proved || !self.node.swarm.behaviour().gate.policy.member(&peer) {
            if retired
                && !proved
                && let Some(channel) = reply
            {
                self.refuse_retired(peer, id, channel)?;
            } else {
                self.node.swarm.close_connection(id);
            }
            return Ok(());
        }
        if let Some(channel) = reply {
            let answer = self.store.ledger.hello(self.store.local, now)?;
            if self
                .node
                .swarm
                .behaviour_mut()
                .auth
                .as_mut()
                .unwrap()
                .send_response(channel, answer)
                .is_err()
            {
                return Ok(());
            }
        }
        let Some(link) = self.links.get_mut(&id) else {
            return Ok(());
        };
        if !link.verified {
            if let Some(ids) = &mut self.node.swarm.behaviour_mut().gate.authenticated {
                ids.insert(id);
            }
            if let Some(server) = &self.astral {
                server.visitors.close(peer, id);
            }
            self.queue.authenticated(peer);
            self.node.grace.remove(&id);
            link.verified = true;
            let name = self.store.ledger.live(now)[&peer]
                .name
                .escape_default()
                .to_string();
            println!("Authenticated {name} {peer} via {}", link.path());
            self.reconcile(now)?;
            self.refresh_relays();
            // Retire a circuit only once the direct replacement proves membership.
            if self
                .links
                .values()
                .any(|l| l.peer == peer && l.verified && !l.relayed)
            {
                for (other, l) in &self.links {
                    if l.peer == peer && l.relayed {
                        self.node.swarm.close_connection(*other);
                    }
                }
            }
            self.publish(now)?;
            self.exchange(peer, now)?;
        }
        Ok(())
    }

    fn refuse_retired(&mut self, peer: PeerId, id: ConnectionId, channel: Reply) -> Result<()> {
        self.links.remove(&id);
        if let Some(server) = &self.astral {
            server.visitors.close(peer, id);
        }
        let gate = &mut self.node.swarm.behaviour_mut().gate;
        if let Some(ids) = &mut gate.authenticated {
            ids.remove(&id);
        }
        let refusal = auth::Hello {
            a: vec![],
            r: vec![],
            h: self.store.ledger.keys.proof(),
        }
        .encode()?;
        let auth = self.node.swarm.behaviour_mut().auth.as_mut().unwrap();
        if auth.send_response(channel, refusal).is_ok() {
            self.node.grace.insert(
                id,
                tokio::time::Instant::now() + std::time::Duration::from_secs(1),
            );
        } else {
            self.node.swarm.close_connection(id);
        }
        Ok(())
    }

    pub(super) fn receive_sync(
        &mut self,
        peer: PeerId,
        connection_id: ConnectionId,
        message: Message<Vec<u8>, Vec<u8>>,
        now: u64,
    ) -> Result<()> {
        self.reconcile(now)?;
        let Some(link) = self
            .links
            .get_mut(&connection_id)
            .filter(|l| l.verified && l.peer == peer)
        else {
            return Ok(());
        };
        let (bytes, reply) = split(message);
        let Ok(packet) = auth::decode(&bytes) else {
            return Ok(());
        };
        if !link.synced {
            link.synced = true;
            println!("Sync {peer} via {}", link.path());
        }
        self.ingest(packet, now)?;
        self.publish(now)?;
        if let Some(channel) = reply
            && self.links.contains_key(&connection_id)
        {
            let answer = self.payload(now)?;
            let _ = self
                .node
                .swarm
                .behaviour_mut()
                .sync
                .as_mut()
                .unwrap()
                .send_response(channel, answer);
        }
        Ok(())
    }
}

type Reply = rr::ResponseChannel<Vec<u8>>;
fn split(message: Message<Vec<u8>, Vec<u8>>) -> (Vec<u8>, Option<Reply>) {
    match message {
        Message::Request {
            request, channel, ..
        } => (request, Some(channel)),
        Message::Response { response, .. } => (response, None),
    }
}

impl crate::Node {
    // Membership and relay service end immediately. Leave only the
    // transport alive briefly to flush a signed withdrawal.
    pub(super) fn notify_withdrawal(
        &mut self,
        peer: PeerId,
        ledger: &super::ledger::Ledger,
        links: &std::collections::HashMap<ConnectionId, super::Link>,
        rotated: bool,
    ) -> Result<()> {
        let cuts = ledger.withdrawal(peer);
        if !rotated && cuts.is_empty() {
            self.revoke(peer);
            return Ok(());
        }
        self.withdraw(peer);
        let history = CircleSet {
            did: ledger.root.clone(),
            h: ledger.keys.proof(),
            r: cuts,
            ..Default::default()
        };
        let mut bytes = vec![];
        ciborium::into_writer(
            &Sync {
                c: vec![history],
                records: vec![],
            },
            &mut bytes,
        )?;
        self.swarm
            .behaviour_mut()
            .sync
            .as_mut()
            .unwrap()
            .send_request(&peer, bytes);
        let until = tokio::time::Instant::now() + std::time::Duration::from_secs(1);
        for (id, link) in links {
            if link.peer == peer {
                self.grace.insert(*id, until);
            }
        }
        Ok(())
    }
}
