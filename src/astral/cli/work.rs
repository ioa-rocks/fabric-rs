//! The same worker operations can go through the local control
//! socket or a direct connection to a listed gate.
use super::{Event, Message, Request, content_arg};
use anyhow::Result;
use clap::Subcommand;

#[derive(Subcommand)]
pub(super) enum Work {
    /// Withdraw one publisher grant signed by this board manager.
    BoardWithdraw {
        name: String,
        child: std::path::PathBuf,
    },
    /// Publish an event. The local daemon can retain a reply with --reply.
    Append {
        #[command(flatten)]
        message: Message,
        #[arg(long)]
        reply: bool,
    },
    /// Read a page of posts after this reader's committed position.
    BoardRead {
        name: String,
        #[arg(long, default_value = "main")]
        cursor: String,
        /// Expected journal ID. Required with a nonzero --after.
        #[arg(long, default_value = "")]
        journal: String,
        #[arg(long, default_value_t = 0)]
        after: i64,
        #[arg(long, default_value_t = 50)]
        n: u32,
    },
    /// Advance only your board cursor, using the journal and after from a page.
    BoardCommit {
        name: String,
        journal: String,
        after: i64,
        #[arg(long, default_value = "main")]
        cursor: String,
    },
    /// Lease pending events.
    Claim {
        name: String,
        #[arg(long, default_value = "worker")]
        consumer: String,
        #[arg(long, default_value_t = 30)]
        lease_s: u32,
        /// Wait for mail before claiming on the same connection.
        #[arg(long, default_value_t = 0)]
        wait_s: u32,
        #[arg(long, default_value_t = 1)]
        n: u32,
    },
    /// Acknowledge an event without a reply.
    Ack {
        name: String,
        event_id: String,
        #[arg(long, default_value = "worker")]
        consumer: String,
    },
    /// Finish a claim with a signed reply.
    Complete {
        name: String,
        event_id: String,
        /// Reply text or - to read UTF-8 from stdin.
        content: String,
        #[arg(long, default_value = "result")]
        kind: String,
        #[arg(long, default_value = "fabric-rs")]
        source: String,
        #[arg(long, default_value = "")]
        payload_ref: String,
    },
    /// Wait for pending mail.
    Wait {
        name: String,
        #[arg(long, default_value_t = 30)]
        timeout_s: u32,
    },
    /// Renew the entity's liveness lease on its inbox host.
    Heartbeat {
        entity: String,
        #[arg(long, default_value_t = 30)]
        ttl_s: u32,
    },
}

impl Work {
    pub(super) fn request(self) -> Result<(&'static str, Request, u32)> {
        let wait = match &self {
            Self::Claim { wait_s, .. } => *wait_s,
            _ => 0,
        };
        let default = Request::default();
        let (op, r) = match self {
            Self::BoardWithdraw { name, child } => {
                use base64::{Engine, prelude::BASE64_STANDARD as B64};
                let value = B64.encode(super::super::credential::read_proof(&child)?);
                (
                    "board-withdraw",
                    Request {
                        name,
                        value,
                        ..default
                    },
                )
            }
            Self::Append { message, reply } => ("append", message.request(reply)?),
            Self::BoardRead {
                name,
                cursor,
                journal,
                after,
                n,
            } => (
                "board-read",
                Request {
                    name,
                    cursor,
                    journal,
                    after,
                    n,
                    ..default
                },
            ),
            Self::BoardCommit {
                name,
                cursor,
                journal,
                after,
            } => (
                "board-commit",
                Request {
                    name,
                    cursor,
                    journal,
                    after,
                    ..default
                },
            ),
            Self::Claim {
                name,
                consumer,
                lease_s,
                wait_s: _,
                n,
            } => (
                "claim",
                Request {
                    name,
                    consumer,
                    lease_s,
                    n,
                    ..default
                },
            ),
            Self::Ack {
                name,
                event_id,
                consumer,
            } => (
                "ack",
                Request {
                    name,
                    event_id,
                    consumer,
                    ..default
                },
            ),
            Self::Complete {
                name,
                event_id,
                kind,
                content,
                source,
                payload_ref,
            } => (
                "complete",
                Request {
                    name,
                    event_id,
                    event: Event {
                        kind,
                        content: content_arg(content)?,
                        source,
                        payload_ref,
                        ..Default::default()
                    },
                    ..default
                },
            ),
            Self::Wait { name, timeout_s } => (
                "wait",
                Request {
                    name,
                    timeout_s,
                    ..default
                },
            ),
            Self::Heartbeat { entity, ttl_s } => (
                "heartbeat",
                Request {
                    name: entity,
                    lease_s: ttl_s,
                    ..default
                },
            ),
        };
        Ok((op, r, wait))
    }
}
