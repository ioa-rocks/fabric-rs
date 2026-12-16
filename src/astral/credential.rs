//! The portable worker credential has the same JSON shape as Go's
//! astral.KeyFile. Only signed terms determine scope and lifetime.
use super::delegation::Scope;
use crate::{auth::Id, authority::Chain};
use anyhow::{Result, ensure};
use base64::{Engine, prelude::BASE64_STANDARD as B64};
use libp2p::identity::Keypair;
use serde::{Deserialize, Serialize};
use std::{fs, io::Read, os::unix::fs::PermissionsExt, path::Path};
use zeroize::{Zeroize, Zeroizing};

pub(super) fn read_proof(path: &Path) -> Result<Vec<u8>> {
    let mut raw = Vec::new();
    let limit = crate::wire::MAX_HELLO;
    fs::File::open(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut raw)?;
    ensure!(raw.len() <= limit, "oversized grant");
    Ok(raw)
}

pub(crate) fn hex(id: &Id) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Serialize, Deserialize)]
struct KeyFile {
    id: String,
    did: String,
    circle: String,
    res: Vec<String>,
    verbs: Vec<String>,
    exp: u64,
    seed: String,
    chain: String,
    #[serde(default)]
    gates: Vec<String>,
    #[serde(default)]
    label: String,
}

impl Drop for KeyFile {
    fn drop(&mut self) {
        self.seed.zeroize()
    }
}

pub(crate) fn encode(
    key: Keypair,
    proof: &Chain,
    wire: &[u8],
    gates: Vec<String>,
    label: &str,
) -> Result<Zeroizing<Vec<u8>>> {
    let leaf = proof.leaf();
    ensure!(leaf.peer == key.public().to_peer_id(), "wrong worker key");
    let file = KeyFile {
        id: hex(&leaf.id),
        did: leaf.terms.aud.clone(),
        circle: leaf.terms.sub.clone(),
        res: leaf.terms.res.iter().map(|r| r.name.clone()).collect(),
        verbs: leaf.terms.verbs.clone(),
        exp: proof.expires,
        seed: B64.encode(key.try_into_ed25519()?.secret().as_ref()),
        chain: B64.encode(wire),
        gates,
        label: label.to_owned(),
    };
    // Allocate once so an encoder resize cannot leave a copy of the seed.
    let mut output = Zeroizing::new(Vec::with_capacity(1024 * 1024));
    serde_json::to_writer(&mut *output, &file)?;
    ensure!(output.len() <= 1024 * 1024, "worker key file too large");
    Ok(output)
}

pub(crate) fn load(path: &Path, circle: &str) -> Result<(Keypair, Chain)> {
    let signer = Signer::read(path)?;
    ensure!(signer.proof.leaf().terms.sub == circle, "wrong circle");
    Ok((signer.key, signer.proof))
}

pub(crate) struct Signer {
    pub key: Keypair,
    pub proof: Chain,
    pub wire: String,
    pub gates: Vec<String>,
}

impl Signer {
    /// Verify a public statement against an independently supplied circle.
    /// The local signing key is distinct from the ephemeral transport key.
    pub fn from_grant(identity: &Path, grant: &Path, issuer: &str) -> Result<Self> {
        let raw = read_proof(grant)?;
        let proof = Chain::verify(&raw, issuer)?;
        let leaf = proof.leaf();
        ensure!(
            (leaf.terms.res.iter().all(|r| r.kind == "subject") && !leaf.terms.res.is_empty())
                || Scope::parse(&proof).is_some(),
            "expected a subject or board grant"
        );
        ensure!(proof.current(crate::auth::now()?), "grant is not current");
        let file = fs::File::open(identity)?;
        let meta = file.metadata()?;
        ensure!(
            meta.is_file() && meta.permissions().mode() & 0o077 == 0,
            "expected a private identity file (0600)"
        );
        let mut secret = Zeroizing::new(Vec::with_capacity(129));
        file.take(129).read_to_end(&mut secret)?;
        ensure!(secret.len() <= 128, "oversized identity key");
        let key = Keypair::from_protobuf_encoding(&secret)?;
        Self::checked(key, proof, B64.encode(raw), vec![])
    }

    /// A caller provisioning a single subject may reject credentials
    /// that confer additional rights even when they cover the operation.
    pub(super) fn check_exact(&self, issuer: &str, subject: &str, verb: &str) -> Result<()> {
        let leaf = &self.proof.leaf().terms;
        ensure!(
            subject.starts_with("subject:")
                && subject.len() > 8
                && !subject.contains('*')
                && !subject.chars().any(char::is_control)
                && matches!(leaf.res.as_slice(),[r] if r.name==subject && r.kind=="subject"
                    && (r.sub.is_empty() || r.sub==issuer))
                && leaf.verbs == [verb]
                && leaf.del == 0
                && self.proof.allows(issuer, "subject", subject, verb),
            "expected a grant for exactly {verb} on {subject}"
        );
        Ok(())
    }

    pub fn read(path: &Path) -> Result<Self> {
        ensure!(
            path.metadata()?.len() <= 1024 * 1024,
            "worker key file too large"
        );
        let raw = Zeroizing::new(fs::read(path)?);
        let file: KeyFile = serde_json::from_slice(&raw)?;
        let mut seed = Zeroizing::new(B64.decode(&file.seed)?);
        ensure!(seed.len() == 32, "invalid worker seed");
        let key = Keypair::ed25519_from_bytes(seed.as_mut_slice())?;
        let proof = Chain::verify(&B64.decode(&file.chain)?, &file.circle)?;
        let leaf = proof.leaf();
        ensure!(
            leaf.terms.aud == file.did && file.id == hex(&leaf.id),
            "worker credential identity mismatch"
        );
        Self::checked(key, proof, file.chain.clone(), file.gates.clone())
    }

    fn checked(key: Keypair, proof: Chain, wire: String, gates: Vec<String>) -> Result<Self> {
        let leaf = proof.leaf();
        ensure!(
            leaf.peer == key.public().to_peer_id(),
            "worker credential identity mismatch"
        );
        ensure!(
            (leaf.terms.del == 0 && !leaf.terms.needs_admin()) || Scope::parse(&proof).is_some(),
            "expected a non-delegating worker key or board manager"
        );
        Ok(Self {
            key,
            proof,
            wire,
            gates,
        })
    }
}
