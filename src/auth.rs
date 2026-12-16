//! Signed envelopes, device membership and v2 handshakes.
use crate::authority::{Chain, history::History};
use crate::wire::MAX_HELLO;
use anyhow::{Context, Result, bail, ensure};
use libp2p::{
    PeerId,
    identity::{PublicKey, ed25519},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_bytes::ByteBuf;
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) type Id = [u8; 32];

pub(super) fn decode<T: DeserializeOwned>(mut raw: &[u8]) -> Result<T> {
    let result = ciborium::from_reader(&mut raw)?;
    ensure!(raw.is_empty(), "trailing CBOR data");
    Ok(result)
}

pub(crate) fn fingerprint(key: &[u8]) -> String {
    Sha256::digest(key)[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub(crate) fn key(did: &str) -> Result<PublicKey> {
    let value = did.strip_prefix("did:key:z").context("expected did:key")?;
    let mut buf = [0; 34];
    ensure!(
        value.len() <= 48
            && bs58::decode(value).onto(&mut buf[..])? == buf.len()
            && buf[..2] == [0xed, 1],
        "expected Ed25519 DID"
    );
    Ok(ed25519::PublicKey::try_from_bytes(&buf[2..])?.into())
}

#[derive(Clone)]
pub(crate) struct Member {
    pub fingerprint: String,
    pub did: String,
    pub id: Id,
    pub issued: u64,
    pub starts: u64,
    pub chain: Chain,
    pub peer: PeerId,
    pub name: String,
    pub expires: u64,
    pub tun: Option<ipnet::Ipv4Net>,
}

pub(super) fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

pub(crate) fn signed<T: DeserializeOwned>(raw: &[u8], signer: &str) -> Result<(Id, T)> {
    let (payload, sig) = envelope(raw)?;
    ensure!(
        key(signer)?.verify(payload, sig),
        "invalid statement signature"
    );
    Ok((Sha256::digest(payload).into(), decode(payload)?))
}

// This verifies only the claimed issuer. Callers must independently
// anchor the issuer through the circle root or a verified parent.
pub(crate) fn issued<T: DeserializeOwned>(
    raw: &[u8],
    issuer: impl FnOnce(&T) -> &str,
) -> Result<(Id, T)> {
    let (payload, sig) = envelope(raw)?;
    let statement = decode(payload)?;
    ensure!(
        key(issuer(&statement))?.verify(payload, sig),
        "invalid issuer signature"
    );
    Ok((Sha256::digest(payload).into(), statement))
}

// Structural inspection only. Use issued or signed for authority.
pub(crate) fn payload<T: DeserializeOwned>(raw: &[u8]) -> Result<T> {
    decode(envelope(raw)?.0)
}

fn envelope(raw: &[u8]) -> Result<(&[u8], &[u8])> {
    // Signatures cover the nested map exactly as received. Locate its slice
    // before decoding fields, so a re-encoding cannot change what we verify.
    let mut d = minicbor::Decoder::new(raw);
    ensure!(d.map()? == Some(2), "invalid envelope");
    let (mut payload, mut sig) = (None, None);
    for _ in 0..2 {
        match d.str()? {
            "payload" => {
                let start = d.position();
                d.skip()?;
                payload = Some(&raw[start..d.position()]);
            }
            "sig" => sig = Some(d.bytes()?),
            _ => bail!("unexpected statement field"),
        }
    }
    ensure!(d.position() == raw.len(), "trailing statement data");
    Ok((
        payload.context("missing payload")?,
        sig.context("missing signature")?,
    ))
}

pub(crate) fn admission(raw: &[u8], root: &str) -> Result<Member> {
    admission_with(raw, root, &History::default())
}

pub(crate) fn admission_with(raw: &[u8], root: &str, history: &History) -> Result<Member> {
    let chain = Chain::verify_with(raw, root, history)?;
    ensure!(
        chain.allows(root, "role", "member", "member"),
        "missing role/member"
    );
    let leaf = chain.leaf();
    let terms = &leaf.terms;
    let tun = if chain.allows(root, "role", "tun", "tun") {
        terms.meta.as_ref().and_then(|m| m.ip.parse().ok())
    } else {
        None
    };
    Ok(Member {
        fingerprint: fingerprint(&key(&terms.aud)?.try_into_ed25519()?.to_bytes()),
        id: leaf.id,
        issued: terms.iat,
        starts: chain.starts,
        expires: chain.expires,
        did: terms.aud.clone(),
        name: terms
            .meta
            .as_ref()
            .map(|m| m.name.clone())
            .unwrap_or_default(),
        peer: leaf.peer,
        tun,
        chain,
    })
}

pub(super) fn verify(raw: &[u8], root: &str, at: u64) -> Result<Member> {
    let member = admission(raw, root)?;
    ensure!(
        member.chain.links.len() == 1 && member.chain.leaf().acks.is_empty(),
        "probe requires direct admission without removal history"
    );
    ensure!(
        member.starts <= at && member.issued <= at && at < member.expires,
        "invalid admission window"
    );
    Ok(member)
}

// Go encodes the nil admissions slice as CBOR null when refusing a
// returning device with a history-only reply. It proves no membership.
fn admissions<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<ByteBuf>, D::Error> {
    Ok(Option::<Vec<ByteBuf>>::deserialize(d)?.unwrap_or_default())
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Hello {
    #[serde(deserialize_with = "admissions")]
    pub a: Vec<ByteBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub r: Vec<ByteBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub h: Vec<ByteBuf>,
}

pub(super) fn present(cert: Vec<u8>) -> Result<Vec<u8>> {
    hello(cert, vec![], vec![])
}

pub(crate) fn hello(
    cert: Vec<u8>,
    revocations: Vec<ByteBuf>,
    handovers: Vec<ByteBuf>,
) -> Result<Vec<u8>> {
    Hello {
        a: vec![cert.into()],
        r: revocations,
        h: handovers,
    }
    .encode()
}

impl Hello {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        ciborium::into_writer(self, &mut out)?;
        ensure!(out.len() <= MAX_HELLO, "oversized hello");
        Ok(out)
    }
}

pub(super) fn check(raw: &[u8], root: &str, peer: PeerId) -> Result<()> {
    let hello: Hello = decode(raw)?;
    ensure!(
        hello.a.len() == 1 && hello.r.is_empty() && hello.h.is_empty(),
        "expected one admission without revocations or handovers"
    );
    let member = verify(&hello.a[0], root, now()?)?;
    ensure!(
        member.peer == peer,
        "admission does not match the transport identity"
    );
    Ok(())
}
