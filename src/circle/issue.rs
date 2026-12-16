//! Issue direct and delegated assertions with the same signed wire format.
//! A renewal retains the entire authorization, including delegation depth.
//! Refuse to reissue terms we cannot represent.
use super::{
    allocation, keys,
    scope::{Changes, Scope},
};
use crate::authority::{Assertion, Meta, Resource};
use crate::{auth, mesh::ledger::Ledger};
use anyhow::{Context, Result, ensure};
use ipnet::Ipv4Net;
use libp2p::identity::Keypair;
use serde::Serialize;
use serde_bytes::ByteBuf;
use std::{
    net::Ipv4Addr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Copy, clap::ValueEnum)]
pub enum Role {
    Device,
    Gate,
    /// Authorize this device key to admit other devices.
    Admin,
}

pub(super) fn nonce() -> Result<ByteBuf> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(bytes.to_vec().into())
}

pub(super) fn sign(key: &Keypair, payload: impl Serialize) -> Result<ByteBuf> {
    let mut encoded = Vec::new();
    ciborium::into_writer(&payload, &mut encoded)?;
    let signature = key.sign(&encoded)?;
    let mut envelope = minicbor::Encoder::new(Vec::new());
    envelope
        .map(2)?
        .str("sig")?
        .bytes(&signature)?
        .str("payload")?;
    let mut wire = envelope.into_writer();
    wire.extend(encoded);
    Ok(wire.into())
}

// A delegated CLI action uses the device key only when explicitly
// requested. The proof must come from this device's current admission.
struct Issuer<'a> {
    did: String,
    parent: Option<&'a auth::Member>,
}

impl<'a> Issuer<'a> {
    fn new(key: &Keypair, ledger: &'a Ledger) -> Result<Self> {
        let did = keys::did(key)?;
        let parent = if did == ledger.signer() {
            None
        } else {
            let peer = key.public().to_peer_id();
            let admin = ledger
                .live(auth::now()?)
                .get(&peer)
                .copied()
                .context("administrator is not a live member")?;
            ensure!(
                admin.chain.allows(&ledger.root, "role", "admin", "admin")
                    && admin.chain.leaf().terms.del > 1,
                "device lacks delegated admission authority"
            );
            Some(admin)
        };
        Ok(Self { did, parent })
    }

    fn proof(&self, ledger: &Ledger) -> Result<Vec<ByteBuf>> {
        Ok(match self.parent {
            Some(parent) => vec![ByteBuf::from(ledger.raw(&parent.id)?)],
            None => ledger.keys.proof(),
        })
    }
}

pub(super) struct Terms<'a> {
    pub device: &'a str,
    pub name: &'a str,
    pub role: Role,
    pub scope: Option<Scope>,
    pub prefix: Option<Ipv4Net>,
    pub ip: Option<Ipv4Addr>,
    pub delegate_subnet: Option<Ipv4Net>,
}

pub(super) fn admit(key: &Keypair, ledger: &Ledger, terms: Terms<'_>) -> Result<ByteBuf> {
    admit_with(key, ledger, terms, false)
}

pub(super) fn admit_with(
    key: &Keypair,
    ledger: &Ledger,
    terms: Terms<'_>,
    restore: bool,
) -> Result<ByteBuf> {
    let peer = auth::key(terms.device)?.to_peer_id();
    super::label(terms.name)?;
    ensure!(
        !ledger.history().any(|m| m.peer == peer),
        "device already known, use renew or restore"
    );
    let acks = ledger.acknowledgements(peer)?;
    if restore {
        ensure!(
            keys::did(key)? == ledger.signer(),
            "only the owner can restore a device"
        );
        ensure!(!acks.is_empty(), "no outstanding removal");
    } else {
        ensure!(
            acks.is_empty(),
            "device was removed, use admit --restore to set fresh terms"
        );
    }
    ensure!(
        !ledger
            .history()
            .any(|m| m.name.eq_ignore_ascii_case(terms.name)),
        "name already assigned"
    );
    let issuer = Issuer::new(key, ledger)?;
    let admin = matches!(terms.role, Role::Admin);
    ensure!(
        !admin || issuer.parent.is_none(),
        "only the circle owner can appoint administrators"
    );
    ensure!(
        terms.delegate_subnet.is_none() || (admin && terms.prefix.is_some()),
        "delegating a subnet requires an administrator with overlay access"
    );
    let scope = terms
        .scope
        .unwrap_or_else(|| Scope::all(terms.prefix.is_some()));
    let gate = matches!(terms.role, Role::Gate);
    ensure!(
        !gate || terms.scope.is_none(),
        "gate roles have fixed member and host scope"
    );
    ensure!(
        scope.tun || terms.delegate_subnet.is_none(),
        "delegating a subnet requires tun scope"
    );
    let verbs = if gate {
        vec!["member".to_owned(), "host".to_owned()]
    } else {
        scope.verbs(admin)
    };
    let ip = if !gate && scope.tun {
        let prefix = terms.prefix.context("tun scope requires a circle subnet")?;
        let pool = issuer
            .parent
            .map(|admin| {
                allocation::range(admin)
                    .context("administrator has no allocation range, use --no-overlay")
            })
            .transpose()?;
        allocation::assign(prefix, ledger, terms.ip, pool, terms.delegate_subnet)?
    } else {
        ensure!(terms.ip.is_none(), "IP requires an overlay device");
        String::new()
    };
    let now = auth::now()?;
    sign(
        key,
        Assertion {
            v: 2,
            aud: terms.device.into(),
            del: if admin { 2 } else { 1 },
            exp: now + 365 * 86400,
            iat: now,
            iss: issuer.did.clone(),
            nbf: now,
            prf: issuer.proof(ledger)?,
            res: vec![Resource {
                sub: "*".into(),
                kind: "*".into(),
                name: "*".into(),
            }],
            sub: ledger.root.clone(),
            typ: "assert".into(),
            acks,
            meta: Some(Meta {
                ip,
                name: terms.name.into(),
                host: String::new(),
                prefix: terms
                    .delegate_subnet
                    .map(|p| p.to_string())
                    .unwrap_or_default(),
            }),
            nonce: nonce()?,
            verbs,
        },
    )
}

pub(super) fn reissue(
    key: &Keypair,
    ledger: &Ledger,
    device: &str,
    restore: bool,
) -> Result<ByteBuf> {
    renew_with(key, ledger, device, restore, Changes::default())
}

pub(super) fn renew_with(
    key: &Keypair,
    ledger: &Ledger,
    device: &str,
    restore: bool,
    changes: Changes,
) -> Result<ByteBuf> {
    let peer = auth::key(device)?.to_peer_id();
    let (raw, acks) = ledger.renewal(peer, restore)?;
    let issuer = Issuer::new(key, ledger)?;
    let member = ledger.admission(raw)?;
    ensure!(
        if issuer.parent.is_some() {
            member.chain.links.len() > 1 && member.chain.leaf().terms.iss == issuer.did
        } else {
            member.chain.links.len() == 1
        },
        "renew with the original issuer to preserve the delegation"
    );
    let mut previous = member.chain.leaf().terms.clone();
    previous.iss = issuer.did.clone();
    changes.update(&mut previous, ledger, issuer.parent)?;
    previous.prf = issuer.proof(ledger)?;
    let mut now = auth::now()?;
    ensure!(previous.iat <= now, "admission is from the future");
    // An administrator's expiry can cap both the old and new grant.
    // With second-resolution timestamps this would leave the winner
    // up to the random nonce. Wait at most one tick before signing.
    if issuer.parent.is_some() && previous.iat == now {
        let tick = UNIX_EPOCH + Duration::from_secs(now + 1);
        if let Ok(delay) = tick.duration_since(SystemTime::now()) {
            std::thread::sleep(delay);
        }
        now = auth::now()?;
        ensure!(previous.iat < now, "clock did not advance");
    }
    previous.acks = acks;
    sign_renewal(key, previous, now)
}

pub(super) fn sign_renewal(key: &Keypair, mut terms: Assertion, now: u64) -> Result<ByteBuf> {
    ensure!(terms.iat <= now, "admission is from the future");
    terms.v = 2;
    terms.iat = now;
    terms.nbf = now;
    terms.exp = (now + 365 * 86400).max(
        terms
            .exp
            .checked_add(1)
            .context("admission expiry exhausted")?,
    );
    terms.nonce = nonce()?;
    sign(key, terms)
}

pub(super) fn remove(key: &Keypair, ledger: &Ledger, device: &str) -> Result<ByteBuf> {
    let issuer = Issuer::new(key, ledger)?;
    let peer = auth::key(device)?.to_peer_id();
    ensure!(ledger.history().any(|m| m.peer == peer), "unknown device");
    let proof = if issuer.parent.is_some() {
        let live = ledger.live(auth::now()?);
        let child = live.get(&peer).context("target has no live admission")?;
        // A renewal changes the administrator's statement ID. Cut under
        // the proof that actually issued this admission.
        let (_, original) = auth::signed::<Assertion>(ledger.raw(&child.id)?, &issuer.did)
            .context("device was not admitted by this administrator")?;
        original.prf
    } else {
        ledger.keys.proof()
    };
    revoke(key, ledger, proof, Target::Device(device))
}

// A sub-key stays anchored to the exact device admission that issued
// it, even after the device has renewed. Reuse that proof for the cut.
pub(super) fn revoke_id(key: &Keypair, ledger: &Ledger, raw: &[u8]) -> Result<ByteBuf> {
    let signer = keys::did(key)?;
    let chain = crate::authority::Chain::verify_with(raw, &ledger.root, &ledger.keys)?;
    let id = chain.leaf().id;
    let proof = if signer == ledger.signer() {
        ledger.keys.proof()
    } else {
        auth::signed::<Assertion>(raw, &signer)?.1.prf
    };
    revoke(
        key,
        ledger,
        proof,
        Target::Statement(serde_bytes::Bytes::new(&id)),
    )
}

#[derive(Serialize)]
enum Target<'a> {
    #[serde(rename = "aud")]
    Device(&'a str),
    #[serde(rename = "id")]
    Statement(&'a serde_bytes::Bytes),
}

fn revoke(
    key: &Keypair,
    ledger: &Ledger,
    proof: Vec<ByteBuf>,
    target: Target<'_>,
) -> Result<ByteBuf> {
    #[derive(Serialize)]
    struct Removal<'a> {
        v: u8,
        at: u64,
        iat: u64,
        iss: &'a str,
        prf: Vec<ByteBuf>,
        sub: &'a str,
        typ: &'a str,
        nonce: ByteBuf,
        target: Target<'a>,
    }
    let now = auth::now()?;
    let signer = keys::did(key)?;
    sign(
        key,
        Removal {
            v: 2,
            at: now,
            iat: now,
            iss: &signer,
            prf: proof,
            sub: &ledger.root,
            typ: "revoke",
            nonce: nonce()?,
            target,
        },
    )
}
