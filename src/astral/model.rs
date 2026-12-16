//! Astral local control contract. Binary fields use base64 in JSON.
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Event {
    pub id: String,
    pub kind: String,
    pub source: String,
    pub content: String,
    pub payload_ref: String,
    pub reply_target: String,
    pub correlation_id: String,
    pub at: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub signer: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    #[serde(with = "binary")]
    pub signature: String,
}

impl Event {
    pub fn prepare(&mut self, label: &str, now: i64) -> Result<()> {
        ensure!(!self.kind.is_empty(), "event kind required");
        let tool = self
            .source
            .split('@')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("unknown");
        self.source = format!("{tool}@{label}");
        if self.at == 0 {
            self.at = now;
        }
        if self.id.is_empty() {
            let mut hash = Sha256::new();
            for part in [
                &self.kind,
                &self.source,
                &self.content,
                &self.payload_ref,
                &self.reply_target,
                &self.correlation_id,
                &self.at.to_string(),
            ] {
                hash.update(part.as_bytes());
                hash.update([0]);
            }
            self.id = super::credential::hex(&hash.finalize().into())[..32].to_owned();
        }
        valid_id(&self.id)
    }
}

fn valid_id(id: &str) -> Result<()> {
    ensure!(
        !id.is_empty() && !id.contains(['/', '\0']),
        "invalid event id"
    );
    Ok(())
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Principal {
    pub key: String,
    #[serde(with = "binary")]
    pub auth: String,
    #[serde(default, with = "binary", skip_serializing_if = "String::is_empty")]
    pub chain: String,
    #[serde(with = "binary")]
    pub sig: String,
    pub at: u64,
}

// The operation always comes from the endpoint, never the JSON body.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Request {
    pub circle: String,
    pub name: String,
    pub principal: Option<Principal>,
    pub event: Event,
    pub event_id: String,
    pub consumer: String,
    pub reply: bool,
    pub lease_s: u32,
    pub entity: String,
    pub host: String,
    pub watcher: String,
    pub ttl_s: u32,
    pub timeout_s: u32,
    pub n: u32,
    pub delivery: String,
    pub accepts: Option<Vec<String>>,
    pub max_events: u32,
    pub mirror_bytes: u32,
    pub idle_s: u32,
    pub spread: Option<bool>,
    pub off: bool,
    pub value: String,
    pub after: i64,
    pub cursor: String,
    pub journal: String,
}

impl Request {
    pub fn validate(&self, op: &str) -> Result<()> {
        if op == "status" {
            return Ok(());
        }
        ensure!(
            !self.name.contains(['\0', '*']) && !self.consumer.contains(['@', '\0']),
            "invalid resource or consumer"
        );
        if matches!(op, "heartbeat" | "watch") {
            ensure!(
                !self.name.is_empty() && !self.name.contains(['/', ' ']),
                "invalid entity"
            );
            if op == "watch" {
                ensure!(
                    self.consumer.starts_with("subject:")
                        && self.consumer.len() > 8
                        && !self.consumer.contains('*')
                        && !self.consumer.starts_with("subject:queues/_reply/"),
                    "invalid watcher"
                );
            }
        } else if matches!(op, "get" | "set") {
            let key = self.name.strip_prefix("register:").unwrap_or("");
            ensure!(
                key.contains('/') && !key.starts_with('/') && !key.ends_with('/'),
                "expected register:entity/key"
            );
        } else {
            ensure!(
                self.name.starts_with("subject:") && self.name.len() > 8,
                "expected subject:<name>"
            );
            ensure!(
                !self.name.starts_with("subject:queues/_reply/"),
                "reply subjects are retired"
            );
        }
        if matches!(op, "complete" | "ack" | "outcome" | "release") {
            valid_id(&self.event_id)?;
        }
        if matches!(op, "board-read" | "board-commit") {
            ensure!(
                (1..=128).contains(&self.cursor.len())
                    && !self.cursor.chars().any(char::is_control),
                "expected a cursor label of 1 to 128 bytes"
            );
            ensure!(self.after >= 0, "invalid board position");
            let initial = op == "board-read" && self.after == 0 && self.journal.is_empty();
            ensure!(
                initial
                    || (self.journal.len() == 32
                        && self.journal.bytes().all(|b| b.is_ascii_hexdigit())),
                "expected the journal ID from board-read"
            );
            if op == "board-read" {
                ensure!((1..=256).contains(&self.n), "expected 1 to 256 posts");
            }
        }
        if op == "append" && self.principal.is_some() {
            valid_id(&self.event.id)?;
            ensure!(
                [
                    &self.event.kind,
                    &self.event.payload_ref,
                    &self.event.correlation_id
                ]
                .iter()
                .all(|s| !s.contains('\0')),
                "ambiguous signed event"
            );
        }
        Ok(())
    }

    pub fn resource(&self, op: &str) -> String {
        if matches!(op, "heartbeat" | "watch") {
            return format!("subject:{}", self.name);
        }
        if let Some((entity, _)) = self
            .name
            .strip_prefix("register:")
            .and_then(|s| s.split_once('/'))
        {
            format!("subject:{entity}")
        } else {
            self.name.clone()
        }
    }
}

// The control socket uses base64 for binary fields. The Go wire
// protocol carries the same bytes as CBOR byte strings.
mod binary {
    use base64::{Engine, prelude::BASE64_STANDARD as B64};
    use serde::{Deserialize, Deserializer, Serializer, ser::Error};
    use serde_bytes::ByteBuf;

    pub fn serialize<S: Serializer>(value: &str, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(value)
        } else {
            serializer.serialize_bytes(&B64.decode(value).map_err(S::Error::custom)?)
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
        if deserializer.is_human_readable() {
            String::deserialize(deserializer)
        } else {
            Ok(B64.encode(ByteBuf::deserialize(deserializer)?))
        }
    }
}
