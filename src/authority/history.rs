//! A circle's DID is stable. Each handover names the next signing key
//! and embeds the preceding signed handover, all the way back to the DID.
use crate::auth::{self, Id};
use anyhow::{Result, ensure};
use serde::Deserialize;
use serde_bytes::ByteBuf;

const MAX_HANDOVERS: usize = 16;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Handover {
    v: u8,
    typ: String,
    sub: String,
    iss: String,
    aud: String,
    iat: u64,
    prf: Vec<ByteBuf>,
    #[serde(default)]
    compromised: bool,
    #[serde(default, rename = "nonce")]
    _nonce: ByteBuf,
}

#[derive(Clone)]
struct Step {
    id: Id,
    raw: ByteBuf,
    next: String,
    at: u64,
    compromised: bool,
}

#[derive(Clone, Default)]
pub(crate) struct History(Vec<Step>);

// Old Go input can still hold facts the durable Rust history disallows.
// Distinguish that case from a corrupt local file, which must fail startup.
#[derive(Debug)]
pub(crate) struct Retired;

impl std::fmt::Display for Retired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("statement no longer honoured under circle key history")
    }
}
impl std::error::Error for Retired {}

impl History {
    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn current<'a>(&'a self, root: &'a str) -> &'a str {
        self.0.last().map_or(root, |step| &step.next)
    }

    pub fn proof(&self) -> Vec<ByteBuf> {
        self.0
            .last()
            .map(|step| step.raw.clone())
            .into_iter()
            .collect()
    }

    pub fn epoch(&self, proof: &[ByteBuf]) -> Option<Id> {
        let raw = proof.first()?;
        self.0
            .iter()
            .find(|step| step.raw == *raw)
            .map(|step| step.id)
    }

    /// An operation can reuse a compiled worker proof after a handover.
    /// Bind its root to the original signed branch, even across a fork.
    pub fn honours(&self, anchor: Option<Id>, issued: u64) -> bool {
        let epoch = match anchor {
            None => 0,
            Some(id) => {
                let Some(i) = self.0.iter().position(|step| step.id == id) else {
                    return false;
                };
                i + 1
            }
        };
        self.0
            .get(epoch)
            .is_none_or(|step| !step.compromised && issued <= step.at)
    }

    /// Vault records have no embedded proof. Untimed policies from an
    /// older clean epoch are usable only from the existing local catalog.
    pub fn verify_record(
        &self,
        root: &str,
        data: &[u8],
        sig: &[u8],
        at: Option<u64>,
        cached: bool,
    ) -> Result<()> {
        if auth::key(self.current(root))?.verify(data, sig) {
            return Ok(());
        }
        for (i, step) in self.0.iter().enumerate() {
            let did = if i == 0 { root } else { &self.0[i - 1].next };
            if auth::key(did)?.verify(data, sig) {
                if step.compromised || !at.map_or(cached, |time| time <= step.at) {
                    return Err(Retired.into());
                }
                return Ok(());
            }
        }
        anyhow::bail!("invalid circle signature")
    }

    pub fn records(&self) -> Vec<ByteBuf> {
        self.0.iter().map(|step| step.raw.clone()).collect()
    }

    /// Verify the entire branch before appending anything. A single
    /// received tip may bring several handovers we missed while offline.
    pub fn learn(&mut self, root: &str, tip: &ByteBuf) -> Result<bool> {
        if self.0.iter().any(|step| step.raw == *tip) {
            return Ok(false);
        }
        let mut branch = Vec::new();
        let mut raw = tip.clone();
        let mut expected = None;
        loop {
            ensure!(branch.len() < MAX_HANDOVERS, "too many handovers");
            let (id, h) = auth::issued::<Handover>(&raw, |h| &h.iss)?;
            ensure!(
                h.v == 2
                    && h.typ == "handover"
                    && h.sub == root
                    && h.iat > 0
                    && h.iss != h.aud
                    && h.prf.len() <= 1,
                "invalid key handover"
            );
            auth::key(&h.aud)?;
            ensure!(
                expected.is_none_or(|key| key == h.aud),
                "broken handover chain"
            );
            branch.push(Step {
                id,
                raw,
                next: h.aud,
                at: h.iat,
                compromised: h.compromised,
            });
            let Some(parent) = h.prf.into_iter().next() else {
                ensure!(h.iss == root, "handover not signed by circle root");
                break;
            };
            expected = Some(h.iss);
            raw = parent;
        }
        branch.reverse();
        let mut used = std::collections::HashSet::from([root]);
        ensure!(
            branch.iter().all(|step| used.insert(&step.next)),
            "cannot reuse a retired signing key"
        );
        ensure!(
            self.0
                .iter()
                .zip(&branch)
                .all(|(known, step)| known.id == step.id),
            "conflicting key handover"
        );
        let count = self.0.len();
        self.0.extend(branch.into_iter().skip(count));
        Ok(self.0.len() > count)
    }

    /// Resolve a root link or return the assertion that must be
    /// verified as a parent. A successor must present the exact signed
    /// handover that installed it.
    pub fn parent<'a>(
        &self,
        root: &str,
        issuer: &str,
        issued: u64,
        proof: &'a [ByteBuf],
    ) -> Result<Option<&'a [u8]>> {
        let epoch = match proof {
            [] => {
                ensure!(issuer == root, "untrusted root issuer");
                0
            }
            [raw] => {
                let Some(index) = self.0.iter().position(|step| step.raw == *raw) else {
                    return Ok(Some(raw));
                };
                ensure!(issuer == self.0[index].next, "wrong handover recipient");
                index + 1
            }
            _ => anyhow::bail!("expected one proof at most"),
        };
        if let Some(step) = self.0.get(epoch)
            && (step.compromised || issued > step.at)
        {
            return Err(Retired.into());
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retirement_applies_to_its_own_epoch() -> Result<()> {
        let first = ByteBuf::from(vec![1]);
        let second = ByteBuf::from(vec![2]);
        let keys = History(vec![
            Step {
                id: [1; 32],
                raw: first.clone(),
                next: "b".into(),
                at: 100,
                compromised: false,
            },
            Step {
                id: [2; 32],
                raw: second.clone(),
                next: "c".into(),
                at: 200,
                compromised: true,
            },
        ]);
        assert!(keys.parent("a", "a", 100, &[])?.is_none());
        assert!(keys.parent("a", "a", 101, &[]).unwrap_err().is::<Retired>());
        assert!(
            keys.parent("a", "b", 150, &[first])
                .unwrap_err()
                .is::<Retired>()
        );
        assert!(
            keys.parent("a", "b", 250, std::slice::from_ref(&second))
                .is_err()
        );
        assert!(keys.parent("a", "c", 250, &[second])?.is_none());
        assert!(keys.parent("a", "c", 250, &[]).is_err());
        Ok(())
    }
}
