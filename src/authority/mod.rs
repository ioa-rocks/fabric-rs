//! Compile a signed, single-parent delegation chain once. Its standing
//! still depends on the current ledger, the operation and the presenter.
pub(crate) mod history;
pub(crate) mod revocation;
mod terms;
pub(crate) use terms::{Assertion, Meta, Resource};

use crate::auth::{self, Id};
use anyhow::{Context, Result, ensure};
use ipnet::Ipv4Net;
use libp2p::PeerId;

const MAX_LINKS: usize = 8;
pub(crate) const MAX_WINDOW: u64 = 400 * 86400;

#[derive(Clone)]
pub(crate) struct Link {
    pub id: Id,
    pub terms: Assertion,
    pub peer: PeerId,
    pub acks: Vec<Id>,
}

impl Link {
    fn decode(raw: &[u8], root: &str) -> Result<Self> {
        let (id, terms) = auth::issued::<Assertion>(raw, |s| &s.iss)?;
        ensure!(
            matches!(terms.v, 1 | 2) && terms.typ == "assert" && terms.sub == root,
            "wrong circle, statement version or type"
        );
        ensure!(
            terms.nbf > 0
                && terms.nbf < terms.exp
                && terms.iat > 0
                && terms.iat < terms.exp
                && terms.exp - terms.nbf <= MAX_WINDOW
                && terms.exp - terms.iat <= MAX_WINDOW,
            "invalid assertion window"
        );
        ensure!(
            (terms.v == 2 || terms.acks.is_empty())
                && terms.acks.len() <= 64
                && terms.acks.windows(2).all(|pair| pair[0] < pair[1]),
            "noncanonical removal acknowledgments"
        );
        let acks = terms
            .acks
            .iter()
            .map(|v| v.as_ref().try_into().context("invalid removal ID"))
            .collect::<Result<_>>()?;
        let peer = auth::key(&terms.aud)?.to_peer_id();
        Ok(Self {
            id,
            terms,
            peer,
            acks,
        })
    }

    fn check_parent(&self, parent: &Self) -> Result<()> {
        let (child, issuer) = (&self.terms, &parent.terms);
        ensure!(
            child.iss == issuer.aud,
            "issuer is not the parent's recipient"
        );
        ensure!(child.del < issuer.del, "delegation depth exhausted");
        ensure!(issuer.contains(child), "grant widens verbs or resources");
        ensure!(
            !child.needs_admin() || issuer.permits("admin"),
            "admission requires admin authority"
        );
        Ok(())
    }
}

// Admin subnets are allocation bounds. A child can inherit the exact
// address of its parent, but a new assignment must be in the bound.
fn overlay(terms: &Assertion, parent: Option<&Assertion>) -> Result<()> {
    let Some(meta) = &terms.meta else {
        return Ok(());
    };
    let parse = |value: &str| -> Result<Option<Ipv4Net>> {
        if value.is_empty() {
            Ok(None)
        } else {
            Ok(Some(value.parse().context("invalid overlay metadata")?))
        }
    };
    let ip = parse(&meta.ip)?;
    let prefix = parse(&meta.prefix)?;
    let Some(issuer) = parent else { return Ok(()) };
    let bound = issuer
        .meta
        .as_ref()
        .and_then(|m| m.prefix.parse::<Ipv4Net>().ok());
    if let Some(ip) = ip {
        ensure!(
            issuer.meta.as_ref().is_some_and(|m| m.ip == meta.ip)
                || bound.is_some_and(|net| net.contains(&ip.addr())),
            "address outside delegated subnet"
        );
    }
    if let Some(prefix) = prefix {
        ensure!(
            prefix == prefix.trunc() && bound.is_some_and(|net| net.contains(&prefix)),
            "subnet outside delegated range"
        );
    }
    Ok(())
}

#[derive(Clone)]
pub(crate) struct Chain {
    anchor: Option<Id>,
    pub links: Vec<Link>,
    pub starts: u64,
    pub expires: u64,
}

impl Chain {
    pub fn verify(raw: &[u8], root: &str) -> Result<Self> {
        let keys = Self::embedded_history(raw, root)?;
        Self::verify_with(raw, root, &keys)
    }

    /// Standalone credentials and first-contact bundles may have no
    /// separate history. Only a verified handover can establish an epoch.
    pub fn embedded_history(raw: &[u8], root: &str) -> Result<history::History> {
        #[derive(serde::Deserialize)]
        struct Header {
            typ: String,
            prf: Vec<serde_bytes::ByteBuf>,
        }
        let mut keys = history::History::default();
        let mut current = serde_bytes::ByteBuf::from(raw);
        for _ in 0..=MAX_LINKS {
            let h: Header = auth::payload(&current)?;
            if h.typ == "handover" {
                keys.learn(root, &current)?;
                return Ok(keys);
            }
            ensure!(
                h.typ == "assert" && h.prf.len() <= 1,
                "invalid assertion chain"
            );
            let Some(next) = h.prf.into_iter().next() else {
                return Ok(keys);
            };
            current = next;
        }
        anyhow::bail!("delegation chain too deep")
    }

    pub fn honoured(&self, keys: &history::History) -> bool {
        keys.honours(self.anchor, self.links[0].terms.iat)
    }

    pub fn verify_with(raw: &[u8], root: &str, history: &history::History) -> Result<Self> {
        let anchor;
        let mut links = vec![];
        let mut link = Link::decode(raw, root)?;
        loop {
            ensure!(links.len() < MAX_LINKS, "delegation chain too deep");
            // Keep only the decoded terms per link. The ledger retains
            // the original bytes for forwarding and statement identity.
            let proof = std::mem::take(&mut link.terms.prf);
            let parent = history.parent(root, &link.terms.iss, link.terms.iat, &proof)?;
            links.push(link);
            let Some(parent) = parent else {
                anchor = history.epoch(&proof);
                break;
            };
            link = Link::decode(parent, root)?;
        }
        links.reverse();
        let mut starts = 0;
        let mut expires = u64::MAX;
        let mut previous = None;
        for link in &links {
            if let Some(parent) = previous {
                link.check_parent(parent)?;
            }
            overlay(&link.terms, previous.map(|p| &p.terms))?;
            starts = starts.max(link.terms.nbf);
            expires = expires.min(link.terms.exp);
            previous = Some(link);
        }
        ensure!(starts < expires, "empty chain window");
        Ok(Self {
            anchor,
            links,
            starts,
            expires,
        })
    }

    pub fn leaf(&self) -> &Link {
        self.links
            .last()
            .expect("verified chains have at least one link")
    }

    pub fn allows(&self, sub: &str, kind: &str, name: &str, verb: &str) -> bool {
        matches!(
            verb,
            "member"
                | "admin"
                | "tun"
                | "host"
                | "publish"
                | "claim"
                | "ack"
                | "read"
                | "sync"
                | "write"
                | "blob"
                | "terminate"
        ) && self
            .links
            .iter()
            .all(|l| l.terms.allows(sub, kind, name, verb))
    }

    pub fn current(&self, now: u64) -> bool {
        self.starts <= now && now < self.expires && self.links.iter().all(|l| l.terms.iat <= now)
    }
}

#[cfg(test)]
impl Chain {
    pub fn fixture(peer: PeerId, id: Id, issued: u64, expires: u64) -> Self {
        let terms = Assertion {
            v: 2,
            aud: String::new(),
            iss: String::new(),
            del: 0,
            exp: expires,
            iat: issued,
            nbf: 1,
            prf: vec![],
            res: vec![],
            sub: String::new(),
            typ: "assert".into(),
            acks: vec![],
            meta: None,
            nonce: serde_bytes::ByteBuf::new(),
            verbs: vec![],
        };
        Self {
            anchor: None,
            links: vec![Link {
                id,
                terms,
                peer,
                acks: vec![],
            }],
            starts: 1,
            expires,
        }
    }
}
