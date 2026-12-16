//! Shared statement wire types. Keep fields in deterministic CBOR order.
//! An issuer must refuse to re-sign terms it cannot represent.
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Resource {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sub: String,
    pub kind: String,
    pub name: String,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Meta {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ip: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub prefix: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Assertion {
    pub v: u8,
    pub aud: String,
    #[serde(default)]
    pub del: u8,
    pub exp: u64,
    pub iat: u64,
    pub iss: String,
    pub nbf: u64,
    pub prf: Vec<ByteBuf>,
    pub res: Vec<Resource>,
    pub sub: String,
    pub typ: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub acks: Vec<ByteBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub meta: Option<Meta>,
    #[serde(default)]
    pub nonce: ByteBuf,
    pub verbs: Vec<String>,
}

impl Resource {
    fn circle<'a>(&'a self, default: &'a str) -> &'a str {
        if self.sub.is_empty() {
            default
        } else {
            &self.sub
        }
    }

    pub fn covers(&self, own: &str, sub: &str, kind: &str, name: &str) -> bool {
        let domain = self.circle(own);
        (domain == "*" || domain == sub)
            && (self.kind == "*" || self.kind == kind)
            && match self.name.strip_suffix('*') {
                Some(prefix) => name.starts_with(prefix),
                None => name == self.name,
            }
    }
}

impl Assertion {
    pub fn permits(&self, verb: &str) -> bool {
        self.verbs
            .iter()
            .any(|v| v == verb || (verb == "sync" && v == "write"))
    }

    pub fn allows(&self, sub: &str, kind: &str, name: &str, verb: &str) -> bool {
        self.permits(verb)
            && self
                .res
                .iter()
                .any(|r| r.covers(&self.sub, sub, kind, name))
    }

    pub fn contains(&self, child: &Self) -> bool {
        child.verbs.iter().all(|v| self.permits(v))
            && child.res.iter().all(|r| {
                self.res
                    .iter()
                    .any(|grant| grant.covers(&self.sub, r.circle(&child.sub), &r.kind, &r.name))
            })
    }

    pub fn needs_admin(&self) -> bool {
        self.verbs
            .iter()
            .any(|v| matches!(v.as_str(), "member" | "admin" | "tun"))
            || self
                .meta
                .as_ref()
                .is_some_and(|m| !m.prefix.is_empty() || !m.ip.is_empty())
    }
}
