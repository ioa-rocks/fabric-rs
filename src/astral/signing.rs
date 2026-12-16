//! Go-compatible operation and reply signatures. The envelope binds
//! the operation to a key. The ledger supplies that key's current rights.
use super::error::Failure;
use super::{
    credential::hex,
    model::{Event, Principal, Request},
};
use crate::{auth, authority::Chain, mesh::ledger::Ledger};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, prelude::BASE64_STANDARD as B64};
use libp2p::identity::Keypair;
use sha2::{Digest, Sha256};

fn fields(tag: &str, parts: &[&str]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update((tag.len() as u64).to_be_bytes());
    h.update(tag);
    h.update((parts.len() as u64).to_be_bytes());
    for s in parts {
        h.update((s.len() as u64).to_be_bytes());
        h.update(s);
    }
    h.finalize().into()
}

impl Event {
    fn append_value(&self, reply: bool) -> String {
        let flag = if reply { "1" } else { "" };
        let mut parts = vec![
            self.kind.as_str(),
            &self.content,
            &self.payload_ref,
            &self.correlation_id,
            flag,
        ];
        if self.reply_target.is_empty() {
            return parts.join("\0");
        }
        parts.push(&self.reply_target);
        format!("v2:{}", hex(&fields("astral-append-v2", &parts)))
    }

    fn reply_digest(&self, circle: &str, name: &str) -> [u8; 32] {
        fields(
            "astral-reply-v2",
            &[
                circle,
                name,
                &self.correlation_id,
                &self.kind,
                &self.content,
                &self.payload_ref,
            ],
        )
    }
    pub fn sign_reply(&mut self, key: &Keypair, did: &str, circle: &str, name: &str) -> Result<()> {
        self.signer = did.to_owned();
        self.signature = B64.encode(key.sign(&self.reply_digest(circle, name))?);
        Ok(())
    }
    pub fn verify_reply(&self, circle: &str, name: &str, id: &str, principal: &str) -> Result<()> {
        ensure!(
            self.correlation_id == id
                && self.signer == principal
                && auth::key(principal)?.verify(
                    &self.reply_digest(circle, name),
                    &B64.decode(&self.signature)?
                ),
            "reply does not match request or claimant"
        );
        Ok(())
    }
}

impl Request {
    pub fn digest(&self, op: &str, at: u64) -> [u8; 32] {
        if op == "board-withdraw" {
            // The child proof includes its exact parent, issuer and audience.
            return fields(
                "astral-board-withdraw-v1",
                &[&self.circle, &self.name, &self.value, &at.to_string()],
            );
        }
        if matches!(op, "board-read" | "board-commit") {
            return fields(
                "astral-board-v1",
                &[
                    op,
                    &self.circle,
                    &self.name,
                    &self.journal,
                    &self.cursor,
                    &self.after.to_string(),
                    &self.n.to_string(),
                    &at.to_string(),
                ],
            );
        }
        let (id, consumer, value): (&str, &str, String) = match op {
            "append" => (&self.event.id, "", self.event.append_value(self.reply)),
            "ack" => (&self.event_id, &self.consumer, String::new()),
            "complete" => (
                &self.event_id,
                "",
                hex(&fields(
                    "astral-complete-v1",
                    &[
                        &self.event.kind,
                        &self.event.content,
                        &self.event.payload_ref,
                    ],
                )),
            ),
            "outcome" | "release" => (&self.event_id, "", String::new()),
            "set" => ("", "", self.value.clone()),
            _ => ("", &self.consumer, String::new()),
        };
        let mut h = Sha256::new();
        for field in [
            "astral-op-v1",
            op,
            &self.circle,
            &self.name,
            id,
            consumer,
            &value,
            &at.to_string(),
        ] {
            h.update(field);
            h.update([0]);
        }
        h.finalize().into()
    }
}

pub(super) struct Actor {
    pub did: String,
    pub label: String,
    pub raw: Vec<u8>,
    pub chain: Chain,
}

impl Actor {
    pub fn verify(p: &Principal, req: &Request, op: &str, now: u64, member: &str) -> Result<Self> {
        let raw = B64.decode(&p.chain)?;
        let chain = Chain::verify(&raw, &req.circle)?;
        let did = chain.leaf().terms.aud.clone();
        let actor = Self {
            label: format!("{}@{member}", &did[did.len() - 8..]),
            did,
            raw,
            chain,
        };
        actor.verify_envelope(p, req, op, now)?;
        Ok(actor)
    }

    // Cached proofs save the chain bytes. Every operation still needs
    // a fresh signature by the same key over its exact fields.
    pub fn verify_envelope(&self, p: &Principal, req: &Request, op: &str, now: u64) -> Result<()> {
        ensure!(now.abs_diff(p.at) <= 300, "stale operation");
        ensure!(
            self.did == p.key
                && self.chain.leaf().id.as_slice() == B64.decode(&p.auth)?
                && auth::key(&p.key)?.verify(&req.digest(op, p.at), &B64.decode(&p.sig)?),
            "invalid principal signature or proof"
        );
        Ok(())
    }

    pub fn authorize(&self, ledger: &Ledger, r: &Request, op: &str, now: u64) -> Result<()> {
        if let Some(scope) = super::delegation::Scope::parse(&self.chain) {
            ensure!(
                scope.permits(op, &r.name),
                Failure::Denied("outside board grant")
            );
            return scope
                .check(&self.chain, ledger, &self.did, now)
                .context(Failure::Denied("board grant withdrawn"));
        }
        ensure!(
            op != "board-withdraw",
            Failure::Denied("board manager required")
        );
        let resource = r.resource(op);
        let allowed = |verb| self.allowed(ledger, &resource, verb, now);
        match op {
            "append" | "outcome" | "release" | "set" => allowed("publish"),
            "ack" => allowed("claim").or_else(|_| allowed("ack")),
            "heartbeat" | "claim" | "wait" | "complete" => allowed("claim"),
            "get" | "watch" | "board-read" | "board-commit" => allowed("read"),
            _ => bail!("unknown operation"),
        }
        .context(Failure::Denied("permission denied"))
    }

    pub fn allowed(&self, ledger: &Ledger, name: &str, verb: &str, now: u64) -> Result<()> {
        ledger.authorize(&self.chain, &self.did, "subject", name, verb, now)
    }
}

// Recheck the exact proof persisted with the hold or reply. A fresh
// grant to the same key cannot make a previously revoked proof valid.
pub(super) fn check_claim(
    ledger: &Ledger,
    raw: &[u8],
    did: &str,
    name: &str,
    now: u64,
) -> Result<()> {
    let chain = Chain::verify(raw, &ledger.root)?;
    ledger.authorize(&chain, did, "subject", name, "claim", now)
}

impl super::credential::Signer {
    pub(super) fn sign(&self, op: &str, r: &mut Request) -> Result<()> {
        let leaf = self.proof.leaf();
        r.circle.clone_from(&leaf.terms.sub);
        if op == "append" && r.event.id.is_empty() {
            let mut random = [0; 32];
            getrandom::fill(&mut random).map_err(|e| anyhow::anyhow!("{e}"))?;
            r.event.id = hex(&random);
        }
        if op == "complete" {
            r.event.correlation_id.clone_from(&r.event_id);
            r.event
                .sign_reply(&self.key, &leaf.terms.aud, &r.circle, &r.name)?;
        }
        let at = auth::now()?;
        ensure!(self.proof.current(at), "key is not current");
        r.principal = Some(Principal {
            key: leaf.terms.aud.clone(),
            auth: B64.encode(leaf.id),
            chain: self.wire.clone(),
            sig: B64.encode(self.key.sign(&r.digest(op, at))?),
            at,
        });
        Ok(())
    }
}

pub(super) fn actor(
    ledger: &Ledger,
    peer: libp2p::PeerId,
    r: &Request,
    op: &str,
    now: u64,
) -> Result<Actor> {
    let members = ledger.live(now);
    let member = members
        .get(&peer)
        .context(Failure::Denied("device inactive"))?;
    if let Some(p) = &r.principal {
        ensure!(
            super::peer::wire::data_op(op),
            Failure::Denied("operator endpoint")
        );
        Actor::verify(p, r, op, now, &member.name).context(Failure::Denied("permission denied"))
    } else {
        Ok(Actor {
            did: member.did.clone(),
            label: member.name.clone(),
            raw: ledger.raw(&member.id)?.to_owned(),
            chain: member.chain.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reply_binds_field_boundaries_subject_and_circle() {
        let mut event = Event {
            kind: "result".into(),
            content: "left\0right".into(),
            correlation_id: "id".into(),
            ..Default::default()
        };
        let original = event.reply_digest("circle", "jobs");
        assert_ne!(original, event.reply_digest("circle", "other"));
        assert_ne!(original, event.reply_digest("other", "jobs"));
        event.content = "left".into();
        event.payload_ref = "right\0".into();
        assert_ne!(original, event.reply_digest("circle", "jobs"));
    }

    #[test]
    fn signed_publish_binds_reply_intent_and_return_address() {
        let mut r = Request {
            circle: "circle".into(),
            name: "subject:jobs".into(),
            ..Default::default()
        };
        r.event.kind = "work".into();
        r.event.id = "id".into();
        let ordinary = r.digest("append", 20);
        r.reply = true;
        let awaited = r.digest("append", 20);
        assert_ne!(ordinary, awaited);
        r.event.reply_target = "subject:results".into();
        assert_ne!(awaited, r.digest("append", 20));
        r.event.correlation_id = "ambiguous\0field".into();
        r.principal = Some(Principal {
            key: String::new(),
            chain: String::new(),
            auth: String::new(),
            sig: String::new(),
            at: 20,
        });
        assert!(r.validate("append").is_err());
    }
}
