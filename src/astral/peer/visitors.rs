//! A listed gate can accept signed requests before a Fabric hello.
//! The proof cache belongs to one live connection. It never enters
//! the roster, the routing table, or the set of relay connections.
use crate::{
    astral::{error::Failure, model::Request, signing::Actor},
    mesh::ledger::Ledger,
};
use anyhow::{Context, Result, ensure};
use libp2p::{PeerId, swarm::ConnectionId};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

const MAX_PROOFS: usize = 8;

#[derive(Default, Clone)]
pub(crate) struct Visitors(Arc<Mutex<HashMap<PeerId, Visit>>>);

struct Visit {
    id: ConnectionId,
    proofs: HashMap<String, Arc<Actor>>,
    rejected: bool,
}

// A signature only keeps the connection while some part of the
// worker's grant remains usable under the current roster.
fn usable(actor: &Actor, ledger: &Ledger, now: u64) -> bool {
    if let Some(scope) = crate::astral::delegation::Scope::parse(&actor.chain) {
        return scope.check(&actor.chain, ledger, &actor.did, now).is_ok();
    }
    let terms = &actor.chain.leaf().terms;
    !terms.needs_admin()
        && terms.del == 0
        && terms.res.iter().any(|res| {
            ["claim", "ack", "publish", "read"]
                .iter()
                .any(|verb| actor.allowed(ledger, &res.name, verb, now).is_ok())
        })
}

impl Visitors {
    // libp2p-stream supplies a peer ID. Permit a single unverified
    // transport for that ID so a second connection cannot reuse a cache.
    pub fn open(&self, peer: PeerId, id: ConnectionId) -> bool {
        let mut visits = self.0.lock().unwrap();
        if visits.contains_key(&peer) {
            return false;
        }
        visits.insert(
            peer,
            Visit {
                id,
                proofs: HashMap::new(),
                rejected: false,
            },
        );
        true
    }

    pub fn close(&self, peer: PeerId, id: ConnectionId) {
        let mut visits = self.0.lock().unwrap();
        if visits.get(&peer).is_some_and(|v| v.id == id) {
            visits.remove(&peer);
        }
    }

    pub fn active(&self) -> Vec<String> {
        let visits = self.0.lock().unwrap();
        let mut peers: Vec<_> = visits
            .iter()
            .filter(|(_, v)| !v.rejected && !v.proofs.is_empty())
            .map(|(p, _)| p.to_string())
            .collect();
        peers.sort();
        peers
    }

    pub fn reconcile(
        &self,
        ledger: &Ledger,
        now: u64,
        can_host: bool,
        mut update: impl FnMut(ConnectionId, bool),
    ) {
        self.0.lock().unwrap().retain(|_, v| {
            if !v.rejected && v.proofs.is_empty() {
                return true;
            }
            v.proofs.retain(|_, proof| usable(proof, ledger, now));
            let keep = can_host && !v.rejected && !v.proofs.is_empty();
            update(v.id, keep);
            keep
        });
    }

    pub(super) fn id(&self, peer: PeerId) -> Option<ConnectionId> {
        self.0
            .lock()
            .unwrap()
            .get(&peer)
            .filter(|v| !v.rejected)
            .map(|v| v.id)
    }

    pub(super) fn authorize(
        &self,
        connection: (PeerId, ConnectionId),
        ledger: &Ledger,
        r: &Request,
        op: &str,
        now: u64,
    ) -> Result<Arc<Actor>> {
        let (peer, id) = connection;
        let denied = || Failure::Denied("worker proof required");
        ensure!(r.circle == ledger.root, denied());
        let p = r.principal.as_ref().context(denied())?;
        let proof = if p.chain.is_empty() {
            ensure!(op != "present", denied());
            let actor = self
                .0
                .lock()
                .unwrap()
                .get(&peer)
                .filter(|v| v.id == id && !v.rejected)
                .and_then(|v| v.proofs.get(&p.auth))
                .cloned()
                .context(denied())?;
            actor.verify_envelope(p, r, op, now).context(denied())?;
            actor
        } else {
            Arc::new(Actor::verify(p, r, op, now, &peer.to_string()).context(denied())?)
        };
        ensure!(usable(&proof, ledger, now), denied());
        if op != "present" {
            proof.authorize(ledger, r, op, now)?;
        }
        let mut visits = self.0.lock().unwrap();
        let v = visits
            .get_mut(&peer)
            .filter(|v| v.id == id && !v.rejected)
            .context(denied())?;
        ensure!(
            v.proofs.len() < MAX_PROOFS || v.proofs.contains_key(&p.auth),
            denied()
        );
        v.proofs.insert(p.auth.clone(), proof.clone());
        Ok(proof)
    }

    pub(super) fn reject(&self, peer: PeerId, id: ConnectionId) {
        if let Some(v) = self.0.lock().unwrap().get_mut(&peer).filter(|v| v.id == id) {
            v.rejected = true;
        }
    }
}
