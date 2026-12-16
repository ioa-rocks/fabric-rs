//! The queue can deliver a signed admission, never issue one. Bind each
//! submission to the transport key and each decision to a verified operator.
use super::{Mesh, ledger::Ledger};
use crate::auth;
use anyhow::{Context, Result, bail, ensure};
use libp2p::{
    PeerId,
    identity::{PublicKey, ed25519},
    request_response::{Message, ResponseChannel},
    swarm::ConnectionId,
};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;

type Packet = Message<Vec<u8>, Vec<u8>>;
type Reply = ResponseChannel<Vec<u8>>;

// Keep even the largest list comfortably below the Go 64 KiB limit.
const MAX_ENTRIES: usize = 128;
const RETENTION: u64 = 3600;
const MAX_CERT: usize = 15 * 1024;

#[derive(Deserialize)]
struct Join {
    device_pub: ByteBuf,
    name: String,
    #[serde(default)]
    circle: String,
}

#[derive(Serialize)]
struct Decision<'a> {
    status: &'a str,
    namespace: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    cert: Option<&'a ByteBuf>,
}

#[derive(Serialize)]
struct Pending {
    fingerprint: String,
    name: String,
    device_pub: ByteBuf,
    received_at: u64,
    status: &'static str,
    circle: String,
    #[serde(skip)]
    peer: PeerId,
    #[serde(skip)]
    cert: Option<ByteBuf>,
}

#[derive(Deserialize)]
struct Command {
    op: String,
    #[serde(default)]
    fp: String,
    #[serde(default)]
    cert: ByteBuf,
}

#[derive(Serialize, Default)]
struct Response<'a> {
    #[serde(skip_serializing_if = "String::is_empty")]
    err: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pending: Option<&'a [Pending]>,
}

fn encode(value: impl Serialize) -> Result<Vec<u8>> {
    let mut bytes = vec![];
    ciborium::into_writer(&value, &mut bytes)?;
    Ok(bytes)
}

pub(super) struct Queue {
    admin: Option<PeerId>,
    requests: Vec<Pending>,
}

impl Queue {
    pub fn new(admin: Option<PeerId>) -> Self {
        Self {
            admin,
            requests: vec![],
        }
    }

    pub fn pending_count(&self, now: u64) -> usize {
        self.requests
            .iter()
            .filter(|item| {
                item.status == "pending" && now.saturating_sub(item.received_at) < RETENTION
            })
            .count()
    }

    pub fn awaiting_collection(&self, peer: PeerId, now: u64) -> bool {
        self.requests.iter().any(|item| {
            item.peer == peer
                && item.cert.is_some()
                && now.saturating_sub(item.received_at) < RETENTION
        })
    }

    pub fn authenticated(&mut self, peer: PeerId) {
        // An authenticated applicant has the admission and no longer
        // needs the introduction window or a copy of the approval.
        self.requests.retain(|r| r.peer != peer || r.cert.is_none());
    }

    fn expire(&mut self, now: u64) {
        self.requests
            .retain(|r| now.saturating_sub(r.received_at) < RETENTION);
    }

    fn submit(&mut self, peer: PeerId, req: Join, ledger: &Ledger, now: u64) -> Result<Vec<u8>> {
        let key: PublicKey = ed25519::PublicKey::try_from_bytes(&req.device_pub)?.into();
        ensure!(key.to_peer_id() == peer, "wrong requester key");
        ensure!(
            req.circle.is_empty() || req.circle == ledger.root,
            "wrong circle"
        );
        ensure!(
            !req.name.is_empty()
                && req.name.len() <= 128
                && !req.name.chars().any(char::is_control),
            "invalid name"
        );
        let fingerprint = auth::fingerprint(&req.device_pub);
        self.expire(now);
        let entry = if let Some(entry) = self.requests.iter().find(|r| r.fingerprint == fingerprint)
        {
            ensure!(entry.peer == peer, "fingerprint collision");
            entry
        } else {
            ensure!(self.requests.len() < MAX_ENTRIES, "queue full");
            println!("Join request {fingerprint} {}", req.name.escape_default());
            self.requests.push(Pending {
                fingerprint,
                name: req.name,
                device_pub: req.device_pub,
                received_at: now,
                status: "pending",
                circle: req.circle,
                peer,
                cert: None,
            });
            self.requests.last().unwrap()
        };
        // Do not redeliver an approval after removal, expiry or replacement.
        if let Some(raw) = &entry.cert {
            let cert = ledger.admission(raw)?;
            ensure!(
                ledger.live(now).get(&peer).is_some_and(|m| m.id == cert.id),
                "stale approval"
            );
        }
        encode(Decision {
            status: entry.status,
            namespace: &ledger.root,
            cert: entry.cert.as_ref(),
        })
    }

    // Validate against a tentative roster. A rejected certificate must
    // have no effect on either the queue or the live membership.
    fn decide(&mut self, cmd: Command, ledger: &mut Ledger, now: u64) -> Result<bool> {
        let item = self
            .requests
            .iter_mut()
            .find(|r| r.fingerprint == cmd.fp)
            .context("unknown fingerprint")?;
        ensure!(item.status == "pending", "request already decided");
        match cmd.op.as_str() {
            "deny" => {
                item.status = "denied";
                Ok(false)
            }
            "approve" => {
                ensure!(cmd.cert.len() <= MAX_CERT, "certificate too large");
                let m = ledger.admission(&cmd.cert)?;
                ensure!(m.peer == item.peer, "admission names a different device");
                let id = m.id;
                let mut candidate = ledger.clone();
                let changed = candidate.admit(m, cmd.cert.clone());
                ensure!(
                    candidate
                        .live(now)
                        .get(&item.peer)
                        .is_some_and(|m| m.id == id),
                    "inactive admission"
                );
                *ledger = candidate;
                item.status = "approved";
                item.cert = Some(cmd.cert);
                Ok(changed)
            }
            _ => bail!("unknown queue operation"),
        }
    }
}

impl Mesh {
    pub(super) fn join_request(
        &mut self,
        peer: PeerId,
        id: ConnectionId,
        message: Packet,
        now: u64,
    ) {
        let Message::Request {
            request, channel, ..
        } = message
        else {
            return;
        };
        if self.links.get(&id).is_none_or(|l| l.peer != peer) {
            return;
        }
        if let Ok(req) = auth::decode(&request)
            && let Ok(bytes) = self.queue.submit(peer, req, &self.store.ledger, now)
        {
            let _ = self
                .node
                .swarm
                .behaviour_mut()
                .join
                .as_mut()
                .unwrap()
                .send_response(channel, bytes);
        }
    }

    pub(super) fn remote_queue(
        &mut self,
        peer: PeerId,
        id: ConnectionId,
        message: Packet,
        now: u64,
    ) -> Result<()> {
        let Message::Request {
            request, channel, ..
        } = message
        else {
            return Ok(());
        };
        if Some(peer) != self.queue.admin
            || !self
                .links
                .get(&id)
                .is_some_and(|l| l.verified && l.peer == peer)
            || !self.store.ledger.live(now).contains_key(&peer)
        {
            return Ok(());
        }
        let bytes = self.manage_queue(&request, now)?;
        self.send_queue(channel, bytes);
        Ok(())
    }

    pub(super) fn manage_queue(&mut self, request: &[u8], now: u64) -> Result<Vec<u8>> {
        let Ok(cmd) = auth::decode::<Command>(request) else {
            return encode(Response {
                err: "invalid queue command".into(),
                ..Default::default()
            });
        };
        self.queue.expire(now);
        let response = if cmd.op == "list" {
            Response {
                pending: Some(&self.queue.requests),
                ..Default::default()
            }
        } else {
            match self.queue.decide(cmd, &mut self.store.ledger, now) {
                Ok(changed) => {
                    self.commit(changed, now)?;
                    Response::default()
                }
                Err(e) => Response {
                    err: e.to_string(),
                    ..Default::default()
                },
            }
        };
        encode(response)
    }

    fn send_queue(&mut self, channel: Reply, bytes: Vec<u8>) {
        let _ = self
            .node
            .swarm
            .behaviour_mut()
            .queue
            .as_mut()
            .unwrap()
            .send_response(channel, bytes);
    }
}
