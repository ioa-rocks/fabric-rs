//! One uvarint-framed CBOR request and reply per /astral/subject/2 stream.
//! Only the data operations below cross a connection. Operator settings
//! never deserialize into a journal request from the network.
use super::super::{
    error::Failure,
    model::{Event, Principal, Request},
};
use anyhow::{Context, Result, bail, ensure};
use fabric_client::BoardPage;
use libp2p::StreamProtocol;
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;
use serde_json::{Value, json};

pub(super) const PROTOCOL: StreamProtocol = StreamProtocol::new("/astral/subject/2");
pub(in crate::astral) const MAX: usize = 256 * 1024;

pub(in crate::astral) fn data_op(op: &str) -> bool {
    matches!(
        op,
        "append"
            | "board-read"
            | "board-commit"
            | "board-withdraw"
            | "claim"
            | "ack"
            | "complete"
            | "outcome"
            | "release"
            | "wait"
            | "get"
            | "set"
            | "heartbeat"
            | "watch"
    )
}

#[derive(Serialize, Deserialize, Clone, Hash, PartialEq, Eq)]
pub(in crate::astral) struct Subject {
    #[serde(rename = "c")]
    pub circle: String,
    #[serde(rename = "n")]
    pub name: String,
}

#[derive(Serialize, Deserialize, Default, Clone)]
#[serde(default)]
pub(in crate::astral) struct Registry {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub refs: Vec<Subject>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub spread: Vec<Subject>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub draining: Vec<Subject>,
}

#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
pub(super) struct Query {
    pub op: String,
    circle: String,
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    event: Option<Event>,
    consumer: String,
    lease_ns: u64,
    n: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    position: Option<Position>,
    event_id: String,
    value: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub principal: Option<Principal>,
    reply: bool,
    #[serde(flatten)]
    pub registry: Registry,
}

#[derive(Serialize, Deserialize)]
struct Position {
    journal: String,
    cursor: String,
    after: i64,
}

impl Query {
    pub fn short_park(&mut self, op: &str) {
        if matches!(op, "wait" | "outcome") {
            // A zero wait on the Go host selects its long default.
            self.lease_ns = self.lease_ns.clamp(1, 1_000_000_000);
        }
    }
    pub fn new(op: &str, r: &Request) -> Self {
        let duration = if matches!(op, "claim" | "heartbeat") {
            r.lease_s
        } else {
            r.timeout_s
        };
        Self {
            op: op.to_owned(),
            circle: r.circle.clone(),
            name: r.name.clone(),
            event: matches!(op, "complete" | "append").then(|| r.event.clone()),
            consumer: r.consumer.clone(),
            lease_ns: u64::from(duration) * 1_000_000_000,
            n: r.n,
            position: matches!(op, "board-read" | "board-commit").then(|| Position {
                journal: r.journal.clone(),
                cursor: r.cursor.clone(),
                after: r.after,
            }),
            event_id: r.event_id.clone(),
            value: r.value.clone(),
            principal: r.principal.clone(),
            reply: r.reply,
            registry: Registry::default(),
        }
    }

    pub fn registry(registry: Registry) -> Self {
        Self {
            op: "registry".into(),
            registry,
            ..Default::default()
        }
    }

    pub fn request(self) -> Result<Request> {
        ensure!(
            data_op(&self.op) || self.op == "present",
            "unknown remote operation"
        );
        let seconds = self.lease_ns.div_ceil(1_000_000_000).min(600) as u32;
        let mut r = Request {
            circle: self.circle,
            name: self.name,
            event: self.event.unwrap_or_default(),
            consumer: self.consumer,
            lease_s: seconds,
            timeout_s: if matches!(self.op.as_str(), "wait" | "outcome") {
                seconds
            } else {
                0
            },
            n: self.n,
            event_id: self.event_id,
            value: self.value,
            principal: self.principal,
            reply: self.reply,
            ..Default::default()
        };
        if let Some(position) = self.position {
            r.journal = position.journal;
            r.cursor = position.cursor;
            r.after = position.after;
        }
        if self.op != "present" {
            r.validate(&self.op)?;
        } else {
            ensure!(
                !r.name.contains('\0') && r.consumer.is_empty(),
                "invalid presentation"
            );
        }
        Ok(r)
    }
}

#[derive(Serialize, Deserialize)]
pub(super) struct Claim {
    event: Event,
    consumer: String,
    lease_until: i64,
    #[serde(default)]
    awaited: bool,
}

#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
pub(super) struct Answer {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub err: String,
    pub fresh: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page: Option<BoardPage>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub claimed: Vec<Claim>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reg: Option<Value>,
    pub woke: String,
    pub delivered: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<Event>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub chain: ByteBuf,
    #[serde(flatten)]
    pub registry: Registry,
}

impl Answer {
    pub fn failure(error: anyhow::Error) -> Self {
        let err = match error.downcast_ref::<Failure>() {
            Some(Failure::Denied(_)) => format!("astral: denied: {error}"),
            Some(Failure::Missing("unknown event")) => "astral: no event".into(),
            Some(Failure::Missing("unknown subject")) => {
                "astral: unknown subject (declare it first)".into()
            }
            Some(Failure::Conflict("subject is draining")) => {
                "astral: subject is draining on this host".into()
            }
            Some(Failure::Gone("subject expired")) => {
                "astral: subject expired (its declarer is gone; do not retry)".into()
            }
            _ if error.is::<rusqlite::Error>() => "astral: journal failure".into(),
            _ => format!("astral: {error}"),
        };
        Self {
            err,
            ..Default::default()
        }
    }

    pub fn result(op: &str, value: Value) -> Result<Self> {
        let mut a = Self::default();
        match op {
            "board-read" | "board-commit" => a.page = Some(serde_json::from_value(value)?),
            "append" => a.fresh = value["fresh"] == true,
            "claim" => a.claimed = serde_json::from_value(value)?,
            "complete" => a.delivered = value["delivered"] == true,
            "outcome" => {
                if let Some(outcome) = value.get("outcome") {
                    a.outcome = Some(serde_json::from_value(outcome.clone())?);
                    a.chain = serde_json::from_value(value["chain"].clone())?;
                    a.woke = "mail".into();
                } else {
                    a.woke = "timeout".into();
                }
            }
            "get" => a.reg = Some(value),
            "wait" => a.woke = value["woke"].as_str().context("missing wake state")?.into(),
            "ack" | "release" | "set" | "heartbeat" | "watch" | "board-withdraw" => {}
            _ => bail!("unsupported operation"),
        }
        Ok(a)
    }

    pub fn local(self, op: &str, r: &Request) -> Result<Value> {
        Ok(match op {
            "board-read" | "board-commit" => {
                let page = self.page.context("missing board page")?;
                ensure!(
                    page.journal.len() == 32
                        && page.journal.bytes().all(|b| b.is_ascii_hexdigit())
                        && (r.journal.is_empty() || r.journal == page.journal),
                    "unexpected board journal"
                );
                let start = page
                    .after
                    .checked_sub(page.posts.len() as i64)
                    .context("invalid board position")?;
                ensure!(
                    page.posts.len() <= r.n as usize
                        && start >= r.after
                        && page
                            .posts
                            .iter()
                            .enumerate()
                            .all(|(i, post)| post.seq == start + i as i64 + 1),
                    "invalid board page"
                );
                serde_json::to_value(page)?
            }
            "append" => json!({"id":r.event.id,"fresh":self.fresh}),
            "claim" => serde_json::to_value(self.claimed)?,
            "complete" => json!({"delivered":self.delivered}),
            "outcome" => match self.outcome {
                Some(event) => json!({"outcome":event}),
                None => json!({}),
            },
            "wait" => json!({"woke":self.woke}),
            "get" => self.reg.context(Failure::Missing("unknown register"))?,
            "ack" | "release" | "set" | "heartbeat" | "watch" | "board-withdraw" => {
                json!({"ok":true})
            }
            _ => bail!("unsupported operation"),
        })
    }
}

pub(in crate::astral) fn encode(value: &impl Serialize) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    ciborium::into_writer(value, &mut buf)?;
    ensure!(buf.len() <= MAX, "Astral frame exceeds 256 KiB");
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_queries_exclude_operator_commands_and_unknown_verbs() {
        for name in [
            "status", "remove", "subjects", "read", "cursor", "drain", "unknown",
        ] {
            let r = Request {
                name: "subject:test".into(),
                ..Default::default()
            };
            assert!(Query::new(name, &r).request().is_err());
        }
    }

    #[test]
    fn withdrawal_signature_binds_child_board_and_issuer() -> Result<()> {
        let request = Request {
            name: "subject:inbox".into(),
            circle: "provider".into(),
            value: "signed-child".into(),
            ..Default::default()
        };
        let op = "board-withdraw";
        let digest = request.digest(op, 1);
        let decoded =
            crate::auth::decode::<Query>(&encode(&Query::new(op, &request))?)?.request()?;
        assert_eq!(digest, decoded.digest(op, 1));
        assert_ne!(digest, decoded.digest(op, 2));
        assert_ne!(digest, decoded.digest("append", 1));
        for change in [
            Request {
                value: "different-child".into(),
                ..decoded.clone()
            },
            Request {
                name: "subject:other".into(),
                ..decoded.clone()
            },
            Request {
                circle: "different-host".into(),
                ..decoded.clone()
            },
        ] {
            assert_ne!(digest, change.digest(op, 1));
        }
        Ok(())
    }

    #[test]
    fn board_signature_binds_reader_journal_position_and_count() -> Result<()> {
        let request = Request {
            name: "subject:news".into(),
            circle: "one".into(),
            journal: "a".repeat(32),
            cursor: "phone".into(),
            after: 3,
            n: 10,
            ..Default::default()
        };
        let op = "board-read";
        let signed = request.digest(op, 1);
        let bytes = encode(&Query::new(op, &request))?;
        let decoded = crate::auth::decode::<Query>(&bytes)?.request()?;
        assert_eq!(decoded.digest(op, 1), signed);
        assert_ne!(decoded.digest("board-commit", 1), signed);
        for other in [
            Request {
                journal: "b".repeat(32),
                ..decoded.clone()
            },
            Request {
                cursor: "desk".into(),
                ..decoded.clone()
            },
            Request {
                after: 4,
                ..decoded.clone()
            },
            Request {
                n: 11,
                ..decoded.clone()
            },
        ] {
            assert_ne!(other.digest(op, 1), signed);
        }
        Ok(())
    }

    #[test]
    fn board_resume_never_infers_a_journal_from_an_offset() {
        let mut r = Request {
            name: "subject:news".into(),
            cursor: "desk".into(),
            n: 5,
            ..Default::default()
        };
        assert!(r.validate("board-read").is_ok());
        assert!(r.validate("board-commit").is_err());
        r.after = 5;
        assert!(r.validate("board-read").is_err());
        r.journal = "a".repeat(32);
        assert!(r.validate("board-commit").is_ok());
        r.cursor = "x".repeat(129);
        assert!(r.validate("board-commit").is_err());
    }

    #[test]
    fn malformed_and_oversized_envelopes_fail_before_delivery() -> Result<()> {
        let mut r = Request {
            name: "subject:test".into(),
            event: Event {
                content: "x".repeat(MAX),
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(encode(&Query::new("append", &r)).is_err());
        r.event.content.clear();
        let mut buf = encode(&Query::new("append", &r))?;
        buf.push(0);
        assert!(crate::auth::decode::<Query>(&buf).is_err());
        r.consumer = "worker@borrowed".into();
        assert!(Query::new("claim", &r).request().is_err());
        Ok(())
    }
}
