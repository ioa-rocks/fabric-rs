//! Bridge authenticated remote calls to the local control socket.
use super::*;
use crate::control::{Reply, Request};
use base64::{Engine, prelude::BASE64_STANDARD as B64};

impl Mesh {
    pub(super) fn local_call(&mut self, request: Request, reply: Reply, now: u64) -> Result<()> {
        match request {
            Request::Graph { json } => self.request_graph(json, reply, now),
            Request::Status => {
                let _ = reply.send(Ok(format!("{:#}", self.status(now))));
            }
            Request::Queue { peer: None, body } => {
                let result = match B64.decode(body) {
                    Ok(bytes)
                        if bytes.len() <= crate::wire::MAX_HELLO
                            && self.node.swarm.behaviour().join.as_ref().is_some() =>
                    {
                        Ok(B64.encode(self.manage_queue(&bytes, now)?))
                    }
                    _ => Err("invalid command or local queue disabled".into()),
                };
                let _ = reply.send(result);
            }
            Request::Queue {
                peer: Some(peer),
                body,
            } => {
                let request = self.start_queue(&peer, &body, now);
                match request {
                    Ok((id, peer)) => {
                        self.pending.insert(id, (peer, reply));
                    }
                    Err(e) => {
                        let _ = reply.send(Err(e.to_string()));
                    }
                }
            }
        }
        Ok(())
    }

    fn start_queue(
        &mut self,
        peer: &str,
        body: &str,
        now: u64,
    ) -> Result<(rr::OutboundRequestId, PeerId)> {
        let peer: PeerId = peer.parse()?;
        ensure!(
            self.store.ledger.live(now).contains_key(&peer)
                && self.links.values().any(|l| l.peer == peer && l.verified),
            "no authenticated link to queue host"
        );
        let bytes = B64.decode(body)?;
        ensure!(
            bytes.len() <= crate::wire::MAX_HELLO,
            "oversized queue message"
        );
        let queue = self
            .node
            .swarm
            .behaviour_mut()
            .queue
            .as_mut()
            .context("queue unavailable")?;
        Ok((queue.send_request(&peer, bytes), peer))
    }

    pub(super) fn queue_event(
        &mut self,
        event: rr::Event<Vec<u8>, Vec<u8>>,
        now: u64,
    ) -> Result<()> {
        match event {
            rr::Event::Message {
                peer,
                connection_id,
                message:
                    rr::Message::Response {
                        request_id,
                        response,
                    },
            } => {
                if let Some((target, reply)) = self.pending.remove(&request_id) {
                    let valid = peer == target
                        && self.store.ledger.live(now).contains_key(&peer)
                        && self
                            .links
                            .get(&connection_id)
                            .is_some_and(|l| l.verified && l.peer == peer);
                    let _ = reply.send(if valid {
                        Ok(B64.encode(response))
                    } else {
                        Err("unverified queue response".into())
                    });
                }
            }
            rr::Event::Message {
                peer,
                connection_id,
                message,
            } => self.remote_queue(peer, connection_id, message, now)?,
            rr::Event::OutboundFailure {
                request_id, error, ..
            } => {
                if let Some((_, reply)) = self.pending.remove(&request_id) {
                    let _ = reply.send(Err(error.to_string()));
                }
            }
            _ => {}
        }
        Ok(())
    }
}
