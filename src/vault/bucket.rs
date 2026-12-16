//! Go's vault/bucket signs RFC 8949 deterministic CBOR. Keep the
//! declarations in encoded key order (length, then UTF-8 bytes).
mod recovery;
use super::{check_name, encode, nonce};
use crate::{auth, authority::history::Retired, mesh::ledger::Ledger};
use anyhow::{Result, ensure};
use libp2p::identity::Keypair;
pub(super) use recovery::Review;
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Genesis {
    name: String,
    nonce: ByteBuf,
    owner: String,
    created_at: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Bucket {
    sig: ByteBuf,
    genesis: Genesis,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedPolicy {
    sig: ByteBuf,
    policy: Policy,
}

fn zero(n: &i64) -> bool {
    *n == 0
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Policy {
    pub bucket: String,
    pub copies: i64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ignore: Vec<String>,
    pub version: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub symlinks: String,
    pub trash_days: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub nested_repos: String,
    #[serde(default, skip_serializing_if = "zero")]
    pub version_days: i64,
    #[serde(default, skip_serializing_if = "zero")]
    pub hold_min_count: i64,
    #[serde(default, skip_serializing_if = "zero")]
    pub hold_min_percent: i64,
}

impl Policy {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.version > 0 && self.copies >= 0,
            "invalid policy version or copy count"
        );
        ensure!(
            (0..=100).contains(&self.hold_min_percent),
            "invalid hold percentage"
        );
        ensure!(
            matches!(self.symlinks.as_str(), "" | "record" | "ignore"),
            "unknown symlinks mode"
        );
        ensure!(
            matches!(self.nested_repos.as_str(), "" | "exclude" | "sync"),
            "unknown nested repository mode"
        );
        Ok(())
    }

    pub fn sign(self, key: &Keypair) -> Result<Vec<u8>> {
        self.validate()?;
        let sig = key.sign(&encode(&self)?)?.into();
        encode(&SignedPolicy { sig, policy: self })
    }

    pub fn verify(raw: &[u8], ledger: &Ledger, id: &str, cached: bool) -> Result<Self> {
        let signed: SignedPolicy = auth::decode(raw)?;
        ensure!(signed.policy.bucket == id, "policy for another bucket");
        signed.policy.validate()?;
        let data = encode(&signed.policy)?;
        ledger
            .keys
            .verify_record(&ledger.root, &data, &signed.sig, None, cached)?;
        Ok(signed.policy)
    }
}

pub(super) fn create(key: &Keypair, owner: String, name: String) -> Result<(Vec<u8>, Vec<u8>)> {
    check_name(&name)?;
    let genesis = Genesis {
        name,
        nonce: nonce()?.to_vec().into(),
        owner,
        created_at: auth::now()?,
    };
    let data = encode(&genesis)?;
    let policy = Policy {
        bucket: blake3::hash(&data).to_hex().to_string(),
        version: 1,
        copies: 2,
        trash_days: 30,
        ..Default::default()
    };
    let bucket = Bucket {
        sig: key.sign(&data)?.into(),
        genesis,
    };
    Ok((encode(&bucket)?, policy.sign(key)?))
}

pub(super) fn signed_by_current(raw: &[u8], ledger: &Ledger) -> Result<bool> {
    let b: Bucket = auth::decode(raw)?;
    Ok(auth::key(ledger.signer())?.verify(&encode(&b.genesis)?, &b.sig))
}

pub(super) fn verify(raw: &[u8], ledger: &Ledger) -> Result<(String, String)> {
    let b: Bucket = auth::decode(raw)?;
    ensure!(b.genesis.owner == ledger.root, "bucket outside this circle");
    ensure!(b.genesis.nonce.len() == 16, "invalid genesis nonce");
    check_name(&b.genesis.name)?;
    let data = encode(&b.genesis)?;
    ledger.keys.verify_record(
        &ledger.root,
        &data,
        &b.sig,
        Some(b.genesis.created_at),
        false,
    )?;
    Ok((blake3::hash(&data).to_hex().to_string(), b.genesis.name))
}
