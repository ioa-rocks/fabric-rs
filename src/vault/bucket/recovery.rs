//! An owner explicitly approves an exact stored genesis and policy.
//! Re-signing the unchanged genesis preserves the bucket ID and data.
use super::*;
use anyhow::Context;
use serde_json::{Value, json};

#[derive(Serialize, Deserialize)]
pub(in crate::vault) struct Review {
    genesis: Genesis,
    policy: Policy,
    signer: String,
    blocked: bool,
    pub digest: String,
}

fn disqualified(result: Result<impl Sized>) -> Result<bool> {
    match result {
        Ok(_) => Ok(false),
        Err(e) if e.is::<Retired>() => Ok(true),
        Err(e) => Err(e),
    }
}

impl Review {
    pub fn inspect(ledger: &Ledger, id: &str, raw: &[u8], policy: &[u8]) -> Result<Option<Self>> {
        let blocked = disqualified(verify(raw, ledger))?;
        let blocked = disqualified(Policy::verify(policy, ledger, id, true))? || blocked;
        let b: Bucket = auth::decode(raw)?;
        let p: SignedPolicy = auth::decode(policy)?;
        ensure!(
            blake3::hash(&encode(&b.genesis)?).to_hex().as_str() == id,
            "wrong genesis"
        );
        let current = auth::key(ledger.signer())?;
        if current.verify(&encode(&b.genesis)?, &b.sig)
            && current.verify(&encode(&p.policy)?, &p.sig)
        {
            return Ok(None);
        }
        let mut item = Self {
            genesis: b.genesis,
            policy: p.policy,
            signer: ledger.signer().into(),
            blocked,
            digest: String::new(),
        };
        item.digest = item.digest()?;
        Ok(Some(item))
    }

    fn digest(&self) -> Result<String> {
        let data = encode(&(
            "vault-review-v1",
            &self.signer,
            &self.genesis,
            &self.policy,
            self.blocked,
        ))?;
        Ok(blake3::hash(&data).to_hex().to_string())
    }

    fn next_policy(&self) -> Result<Policy> {
        let mut policy = self.policy.clone();
        policy.version = policy
            .version
            .checked_add(1)
            .context("policy version exhausted")?;
        Ok(policy)
    }

    pub fn sign(self, owner: &str, key: &Keypair) -> Result<Value> {
        use base64::{Engine, prelude::BASE64_STANDARD as B64};
        ensure!(
            self.digest == self.digest()?
                && self.genesis.owner == owner
                && auth::key(&self.signer)? == key.public(),
            "review no longer matches owner"
        );
        let data = encode(&self.genesis)?;
        check_name(&self.genesis.name)?;
        ensure!(
            self.genesis.nonce.len() == 16
                && blake3::hash(&data).to_hex().as_str() == self.policy.bucket,
            "wrong genesis"
        );
        let policy = self.next_policy()?.sign(key)?;
        let b = Bucket {
            sig: key.sign(&data)?.into(),
            genesis: self.genesis,
        };
        Ok(
            json!({"digest":self.digest,"genesis_b64":B64.encode(encode(&b)?),"policy_b64":B64.encode(policy)}),
        )
    }

    pub fn check(&self, digest: &str, ledger: &Ledger, raw: &[u8], policy: &[u8]) -> Result<()> {
        let b: Bucket = auth::decode(raw)?;
        ensure!(
            self.digest == digest && encode(&b.genesis)? == encode(&self.genesis)?,
            "stale review"
        );
        ensure!(
            auth::key(ledger.signer())?.verify(&encode(&b.genesis)?, &b.sig),
            "expected current owner signature"
        );
        ensure!(
            Policy::verify(policy, ledger, &self.policy.bucket, false)? == self.next_policy()?,
            "unexpected policy change"
        );
        Ok(())
    }
}
