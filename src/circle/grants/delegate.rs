//! A local board manager signs a child without a provider secret, network
//! access, membership or a copy of the provider's ledger.
use crate::{
    astral::{
        credential::{Signer, hex},
        delegation::Scope,
    },
    auth,
    authority::{Assertion, Chain},
    circle::{files, issue},
    wire::MAX_HELLO,
};
use anyhow::{Result, ensure};
use base64::{Engine, prelude::BASE64_STANDARD as B64};
use clap::Args;
use std::path::PathBuf;

#[derive(Args)]
pub(crate) struct Delegate {
    /// Manager's private Ed25519 identity.key.
    #[arg(long)]
    identity: PathBuf,
    /// Public manager grant from the provider.
    #[arg(long)]
    grant: PathBuf,
    /// Expected provider circle DID.
    #[arg(long)]
    issuer: String,
    /// Exact board subject to confirm against the parent.
    #[arg(long)]
    subject: String,
    /// Publisher's Ed25519 did:key.
    #[arg(long)]
    aud: String,
    /// Effective expiry is capped by the parent.
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u64).range(1..=400))]
    days: u64,
    #[arg(long)]
    out: PathBuf,
}

impl Delegate {
    pub(crate) fn run(self) -> Result<()> {
        let signer = Signer::from_grant(&self.identity, &self.grant, &self.issuer)?;
        ensure!(
            Scope::parse(&signer.proof).is_some_and(|s| s.manager && s.subject == self.subject),
            "expected manager grant for this exact board"
        );
        auth::key(&self.aud)?;
        let parent = &signer.proof.leaf().terms;
        let now = auth::now()?;
        let child = Assertion {
            v: 2,
            typ: "assert".into(),
            iss: parent.aud.clone(),
            sub: self.issuer.clone(),
            aud: self.aud,
            iat: now,
            nbf: now,
            exp: signer.proof.expires.min(now + self.days * 86400),
            prf: vec![B64.decode(&signer.wire)?.into()],
            res: parent.res.clone(),
            verbs: vec!["publish".into()],
            del: 0,
            meta: None,
            acks: vec![],
            nonce: issue::nonce()?,
        };
        let raw = issue::sign(&signer.key, child)?;
        ensure!(raw.len() <= MAX_HELLO, "oversized grant");
        let proof = Chain::verify(&raw, &self.issuer)?;
        ensure!(
            proof.current(now) && Scope::parse(&proof).is_some_and(|s| !s.manager),
            "invalid child grant"
        );
        files::write(&self.out, &raw, false)?;
        println!(
            "{} {} expires={}",
            hex(&proof.leaf().id),
            proof.leaf().terms.aud,
            proof.expires
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{astral::delegation::board_resource, circle::keys};
    use libp2p::identity::Keypair;

    #[test]
    fn manager_signature_cannot_widen_the_parent() -> Result<()> {
        let owner = Keypair::generate_ed25519();
        let bob = Keypair::generate_ed25519();
        let root = keys::did(&owner)?;
        let journal = "a".repeat(32);
        assert!(board_resource(&root, "subject:*", &journal).is_err());
        assert!(board_resource(&root, "subject:one", "*").is_err());
        let parent = Assertion {
            v: 2,
            typ: "assert".into(),
            iss: root.clone(),
            sub: root.clone(),
            aud: keys::did(&bob)?,
            iat: 10,
            nbf: 10,
            exp: 100,
            prf: vec![],
            res: vec![board_resource(&root, "subject:one", &journal)?],
            verbs: vec!["publish".into()],
            del: 1,
            meta: None,
            acks: vec![],
            nonce: issue::nonce()?,
        };
        let child = Assertion {
            iss: parent.aud.clone(),
            aud: keys::did(&Keypair::generate_ed25519())?,
            del: 0,
            exp: 200,
            prf: vec![issue::sign(&owner, &parent)?],
            ..parent
        };
        let verify = |terms: &Assertion| Chain::verify(&issue::sign(&bob, terms)?, &root);
        let proof = verify(&child)?;
        assert!(proof.current(99));
        assert!(!proof.current(100));
        assert!(Scope::parse(&proof).is_some_and(|s| !s.manager));
        for verb in ["read", "claim", "admin", "member"] {
            assert!(
                verify(&Assertion {
                    verbs: vec![verb.into()],
                    ..child.clone()
                })
                .is_err()
            );
        }
        assert!(
            verify(&Assertion {
                del: 1,
                ..child.clone()
            })
            .is_err()
        );
        let mut other = child.clone();
        other.res[0].name = format!("{journal}/subject:two");
        assert!(verify(&other).is_err());
        other.res[0].kind = "subject".into();
        other.res[0].name = "subject:one".into();
        assert!(verify(&other).is_err());
        Ok(())
    }
}
