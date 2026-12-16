//! Root removals participate in winner selection. A delegated revocation
//! applies only below the exact statement naming its signer.
use super::{Chain, Link, history::History};
use crate::auth::{self, Id};
use anyhow::{Result, bail, ensure};
use libp2p::PeerId;
use serde::Deserialize;
use serde_bytes::ByteBuf;

#[derive(Deserialize)]
struct Target {
    id: Option<ByteBuf>,
    aud: Option<String>,
    #[serde(default)]
    before: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Revocation {
    v: u8,
    typ: String,
    sub: String,
    iss: String,
    prf: Vec<ByteBuf>,
    target: Target,
    iat: u64,
    #[serde(default, rename = "at")]
    _at: u64,
    #[serde(default, rename = "nonce")]
    _nonce: ByteBuf,
}

#[derive(Clone)]
pub(crate) enum Cut {
    Statement(Id),
    Removal(PeerId),
    Sweep(PeerId, u64),
}

#[derive(Clone)]
pub(crate) struct Revoker {
    pub cut: Cut,
    pub ancestor: Option<Id>,
}

impl Revoker {
    pub fn verify(raw: &[u8], root: &str, history: &History) -> Result<(Id, Self)> {
        let (id, r) = auth::issued::<Revocation>(raw, |r| &r.iss)?;
        ensure!(
            matches!(r.v, 1 | 2) && r.typ == "revoke" && r.sub == root,
            "invalid revocation"
        );
        let ancestor = if let Some(parent) = history.parent(root, &r.iss, r.iat, &r.prf)? {
            let chain = Chain::verify_with(parent, root, history)?;
            ensure!(
                chain.leaf().terms.aud == r.iss,
                "revocation issuer does not hold proof"
            );
            Some(chain.leaf().id)
        } else {
            None
        };
        let cut = match (r.target.id, r.target.aud) {
            (Some(bytes), None) if bytes.len() == 32 => Cut::Statement(bytes.as_ref().try_into()?),
            (None, Some(did)) => {
                let peer = auth::key(&did)?.to_peer_id();
                if r.v == 1 {
                    Cut::Sweep(peer, r.target.before)
                } else {
                    ensure!(r.target.before == 0, "v2 removal carries a legacy cut");
                    Cut::Removal(peer)
                }
            }
            _ => bail!("invalid revocation target"),
        };
        Ok((id, Self { cut, ancestor }))
    }

    pub fn root_removal(&self, peer: PeerId) -> bool {
        self.ancestor.is_none() && matches!(self.cut,Cut::Removal(p) if p==peer)
    }

    pub fn targets(&self, id: &Id, link: &Link, parents: &[Link]) -> bool {
        if let Some(ancestor) = self.ancestor
            && !parents.iter().any(|p| p.id == ancestor)
        {
            return false;
        }
        match self.cut {
            Cut::Statement(target) => target == link.id,
            Cut::Sweep(peer, before) => peer == link.peer && link.terms.iat <= before,
            Cut::Removal(peer) => peer == link.peer && link.acks.binary_search(id).is_err(),
        }
    }
}
