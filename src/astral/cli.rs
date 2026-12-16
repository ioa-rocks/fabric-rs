//! Choose the local SDK socket or a standalone signed worker.
mod backup;
mod mirror;
mod work;
use super::{
    client::Client,
    model::{Event, Request},
};
use anyhow::{Context, Result, ensure};
use clap::{Args, Subcommand};
use std::{
    io::{self, Read},
    path::PathBuf,
};
use work::Work;

#[derive(Args)]
pub struct Astral {
    #[command(flatten)]
    selection: crate::circle::selection::Selection,
    /// Sign operations with this worker key.
    #[arg(long, global = true)]
    key: Option<PathBuf>,
    #[command(subcommand)]
    command: Mode,
}

#[derive(Args)]
struct Message {
    name: String,
    /// Event text or - to read UTF-8 from stdin.
    content: String,
    #[arg(long, default_value = "request")]
    kind: String,
    #[arg(long, default_value = "fabric-rs")]
    source: String,
    #[arg(long, default_value = "")]
    id: String,
    #[arg(long, default_value = "")]
    payload_ref: String,
    #[arg(long, default_value = "")]
    reply_target: String,
    #[arg(long, default_value = "")]
    correlation_id: String,
}

// Read exactly once before signing or retrying. Go's contentArg trims
// trailing linefeeds on piped input and preserves literal arguments.
fn content_arg(arg: String) -> Result<String> {
    use super::peer::wire::MAX;
    if arg != "-" {
        return Ok(arg);
    }
    let mut text = String::new();
    io::stdin().take(MAX as u64 + 1).read_to_string(&mut text)?;
    ensure!(text.len() <= MAX, "input exceeds the frame limit");
    text.truncate(text.trim_end_matches('\n').len());
    Ok(text)
}

impl Message {
    fn request(self, reply: bool) -> Result<Request> {
        Ok(Request {
            name: self.name,
            reply,
            event: Event {
                id: self.id,
                kind: self.kind,
                source: self.source,
                content: content_arg(self.content)?,
                payload_ref: self.payload_ref,
                reply_target: self.reply_target,
                correlation_id: self.correlation_id,
                ..Default::default()
            },
            ..Default::default()
        })
    }
}

#[derive(Subcommand)]
enum Mode {
    /// Copy the complete local Astral journal into a new private SQLite file.
    Backup { output: PathBuf },
    /// Sign a publish-only board grant locally using a manager credential.
    Delegate(crate::circle::delegate::Delegate),
    #[command(flatten)]
    Local(Action),
    /// Check one exact direct subject grant offline. Does not check host revocations.
    CheckGrant {
        #[arg(long)]
        identity: PathBuf,
        #[arg(long)]
        grant: PathBuf,
        #[arg(long)]
        issuer: String,
        #[arg(long)]
        subject: String,
        #[arg(long, value_parser=["read","publish","claim","ack"])]
        verb: String,
    },
    /// Dial a listed gate with a bundled --key or a local --identity and public --grant.
    Worker {
        /// Recipient-owned Ed25519 identity.key, never sent to the issuer.
        #[arg(long, requires_all = ["grant", "issuer"], conflicts_with = "key")]
        identity: Option<PathBuf>,
        /// Public CBOR grant signed for this identity.
        #[arg(long, requires = "identity")]
        grant: Option<PathBuf>,
        /// Expected issuing circle DID from a trusted introduction.
        #[arg(long, requires = "identity")]
        issuer: Option<String>,
        /// Route a replicated board operation using a circle-signed manifest.
        #[arg(long, conflicts_with = "gate")]
        placement: Option<PathBuf>,
        /// Pin the exact signed manifest by BLAKE3 digest before dialing.
        #[arg(long, requires = "placement")]
        placement_hash: Option<String>,
        /// Override the gate addresses in the key file. Repeat for fallback.
        #[arg(long, global = true)]
        gate: Vec<String>,
        #[command(subcommand)]
        action: Work,
    },
}

#[derive(Subcommand)]
enum Action {
    /// Configure a passive copy of a persistent board.
    #[command(subcommand)]
    Mirror(mirror::Mirror),
    #[command(flatten)]
    Work(Work),
    Status,
    /// Declare or update a hosted subject.
    Subject {
        name: String,
        #[arg(long,default_value="exclusive",value_parser=["exclusive","shared","board"])]
        delivery: String,
        #[arg(long, value_delimiter = ',')]
        accepts: Vec<String>,
        #[arg(long, default_value_t = 0)]
        max_events: u32,
        #[arg(long, default_value_t = 0)]
        idle_s: u32,
        #[arg(long)]
        spread: bool,
    },
    /// Select one remote host by PeerId or label. An empty string clears it.
    Host {
        name: String,
        host: String,
    },
    Drain {
        name: String,
        #[arg(long)]
        off: bool,
    },
    /// Permanently delete the local journal and its calls.
    Remove {
        name: String,
    },
    /// Publish, wait for the reply and release it.
    Call {
        #[command(flatten)]
        message: Message,
        #[arg(long, default_value_t = 30)]
        timeout_s: u32,
    },
    Outcome {
        name: String,
        event_id: String,
        #[arg(long, default_value_t = 0)]
        timeout_s: u32,
    },
    Release {
        name: String,
        event_id: String,
    },
    /// Inspect ordered events without consuming them.
    Read {
        name: String,
        #[arg(long, default_value_t = 0)]
        after: i64,
        #[arg(long, default_value = "")]
        cursor: String,
        #[arg(long, default_value_t = 50)]
        n: u32,
    },
    /// Advance a named reader after committing its work.
    Cursor {
        name: String,
        cursor: String,
        after: i64,
    },
    /// Deliver a system event to a subject when the lease lapses.
    Watch {
        entity: String,
        watcher: String,
    },
    Get {
        name: String,
    },
    Set {
        name: String,
        value: String,
    },
}

impl Astral {
    pub async fn run(self) -> Result<()> {
        match self.command {
            Mode::Backup { output } => {
                ensure!(
                    self.key.is_none(),
                    "backup requires local filesystem access, no --key"
                );
                backup::snapshot(&self.selection.root()?, &output)
            }
            Mode::Delegate(request) => {
                ensure!(
                    self.selection.absent() && self.key.is_none(),
                    "delegate uses only --identity and --grant"
                );
                request.run()
            }
            Mode::CheckGrant {
                identity,
                grant,
                issuer,
                subject,
                verb,
            } => {
                ensure!(
                    self.selection.absent() && self.key.is_none(),
                    "check-grant needs only a local identity and a public grant"
                );
                let signer = super::credential::Signer::from_grant(&identity, &grant, &issuer)?;
                signer.check_exact(&issuer, &subject, &verb)?;
                println!(
                    "{}",
                    serde_json::json!({
                        "audience":signer.proof.leaf().terms.aud,
                        "expires":signer.proof.expires,
                        "revocations_checked":false
                    })
                );
                Ok(())
            }
            Mode::Worker {
                placement,
                placement_hash,
                gate,
                action,
                identity,
                grant,
                issuer,
            } => {
                ensure!(self.selection.absent(), "worker does not use --state");
                use super::credential::Signer;
                let signer = match (self.key, identity, grant, issuer) {
                    (Some(path), None, None, None) => Signer::read(&path)?,
                    (None, Some(key), Some(proof), Some(root)) => {
                        Signer::from_grant(&key, &proof, &root)?
                    }
                    _ => anyhow::bail!("worker requires --key or --identity, --grant and --issuer"),
                };
                let (op, r, wait) = action.request()?;
                let result = if let Some(path) = placement {
                    ensure!(wait == 0, "ordered boards do not support wait");
                    let raw = super::placement::read(&path)?;
                    if let Some(hash) = placement_hash {
                        ensure!(
                            blake3::hash(&raw).to_hex().as_str() == hash,
                            "placement hash mismatch"
                        );
                    }
                    tokio::time::timeout(
                        std::time::Duration::from_secs(30),
                        super::peer::ordered::run(signer, &raw, op, r),
                    )
                    .await
                    .context("ordered request timed out, outcome unknown")??
                } else {
                    super::peer::worker::run(signer, gate, op, r, wait).await?
                };
                println!("{result}");
                Ok(())
            }
            Mode::Local(action) => {
                let root = self.selection.root()?;
                action.run(Client::open(&root, self.key.as_deref())?).await
            }
        }
    }
}

impl Action {
    async fn run(self, client: Client) -> Result<()> {
        let default = Request::default();
        let (op, r) = match self {
            Action::Work(work) => {
                let (op, r, wait) = work.request()?;
                if wait > 0 {
                    client
                        .call(
                            "wait",
                            Request {
                                name: r.name.clone(),
                                timeout_s: wait,
                                ..default
                            },
                        )
                        .await?;
                }
                (op, r)
            }
            Action::Mirror(action) => action.request(),
            Action::Status => ("status", default),
            Action::Subject {
                name,
                delivery,
                accepts,
                max_events,
                idle_s,
                spread,
            } => (
                "subjects",
                Request {
                    name,
                    delivery,
                    accepts: Some(accepts),
                    max_events,
                    idle_s,
                    spread: spread.then_some(true),
                    ..default
                },
            ),
            Action::Remove { name } => ("remove", Request { name, ..default }),
            Action::Host { name, host } => (
                "hosts",
                Request {
                    name,
                    host,
                    ..default
                },
            ),
            Action::Drain { name, off } => (
                "drain",
                Request {
                    name,
                    off,
                    ..default
                },
            ),
            Action::Call { message, timeout_s } => {
                let name = message.name.clone();
                let ack = client.call("append", message.request(true)?).await?;
                let event_id = ack["id"].as_str().context("missing request id")?.to_owned();
                let handle = Request {
                    name,
                    event_id,
                    timeout_s,
                    ..default
                };
                let result = client.call("outcome", handle.clone()).await;
                let released = client.call("release", handle).await;
                let result = result?;
                released?;
                ensure!(
                    result.get("outcome").is_some(),
                    "timed out waiting for reply"
                );
                println!("{}", result["outcome"]);
                return Ok(());
            }
            Action::Outcome {
                name,
                event_id,
                timeout_s,
            } => (
                "outcome",
                Request {
                    name,
                    event_id,
                    timeout_s,
                    ..default
                },
            ),
            Action::Release { name, event_id } => (
                "release",
                Request {
                    name,
                    event_id,
                    ..default
                },
            ),
            Action::Read {
                name,
                after,
                cursor,
                n,
            } => (
                "read",
                Request {
                    name,
                    after,
                    cursor,
                    n,
                    ..default
                },
            ),
            Action::Cursor {
                name,
                cursor,
                after,
            } => (
                "cursor",
                Request {
                    name,
                    after,
                    cursor,
                    ..default
                },
            ),
            Action::Watch { entity, watcher } => (
                "watch",
                Request {
                    name: entity,
                    consumer: watcher,
                    ..default
                },
            ),
            Action::Set { name, value } => (
                "set",
                Request {
                    name,
                    value,
                    ..default
                },
            ),
            Action::Get { name } => ("get", Request { name, ..default }),
        };
        println!("{}", client.call(op, r).await?);
        Ok(())
    }
}
