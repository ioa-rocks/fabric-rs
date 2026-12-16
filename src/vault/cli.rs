//! Bucket commands. Signing happens in the CLI, before the API request.
mod budget;
mod client;
use super::bucket::{self, Policy};
use crate::circle;
use anyhow::{Context, Result, bail, ensure};
use axum::http::Method;
use base64::{Engine, prelude::BASE64_STANDARD as B64};
use clap::{Args, Subcommand};
use client::{Client, path};
use serde_json::{Value, json};
use std::path::PathBuf;

#[derive(Args)]
pub struct Bucket {
    #[command(flatten)]
    selection: crate::circle::selection::Selection,
    /// Owner signatures only. Prompts when omitted.
    #[arg(long, global = true)]
    passphrase_file: Option<PathBuf>,
    #[command(subcommand)]
    command: Action,
}

#[derive(Subcommand)]
enum Action {
    Status,
    /// List declared mounts, or ask the running node to mount a bucket.
    Mount {
        #[arg(requires = "dir")]
        bucket: Option<String>,
        #[arg(requires = "bucket")]
        dir: Option<PathBuf>,
        /// Allow edits on a full or cache placement.
        #[arg(long, requires = "dir")]
        write: bool,
    },
    /// Stop serving a mount and forget its declaration.
    Unmount {
        dir: PathBuf,
    },
    /// Hash held content and quarantine damaged copies.
    Scrub {
        bucket: Option<String>,
    },
    /// Remove unretained content at least one hour old.
    Reclaim {
        #[arg(long)]
        dry_run: bool,
    },
    List,
    /// Review stored buckets after rotation or re-sign one reviewed record.
    Recover {
        /// Exact digest from the review, including genesis and policy.
        #[arg(long)]
        approve: Option<String>,
    },
    /// Print the signed genesis and policy as base64 CBOR.
    Signed {
        bucket: String,
    },
    Create {
        name: String,
    },
    /// Read the signed policy, or sign the next version with set.
    Policy {
        bucket: String,
        #[command(subcommand)]
        action: Option<PolicyAction>,
    },
    Place {
        bucket: String,
        #[arg(value_parser=["full","cache","none","folder"])]
        mode: Option<String>,
        #[arg(requires = "mode")]
        dir: Option<PathBuf>,
        /// Reconcile the current folder immediately.
        #[arg(long, conflicts_with = "mode")]
        rescan: bool,
        /// Cache budget in bytes or binary units (e.g. 1.5G). Use none to remove it.
        #[arg(long,requires="mode",value_parser=budget::parse)]
        keep: Option<i64>,
        /// Write new content under this absolute directory. Use default to reset.
        #[arg(long, requires = "mode")]
        at: Option<String>,
    },
    /// Export held content into a new or empty directory.
    Project {
        bucket: String,
        dir: PathBuf,
    },
    /// Upload a file. Use - and --name to read standard input.
    Put {
        bucket: String,
        file: PathBuf,
        #[arg(long)]
        name: Option<String>,
        #[arg(long = "tag")]
        tags: Vec<String>,
    },
    Replace {
        bucket: String,
        reference: String,
        file: PathBuf,
    },
    Ls {
        bucket: String,
        #[arg(long = "tag")]
        tags: Vec<String>,
    },
    /// Write to stdout or a new file. Ranges are inclusive, e.g. 0-1023.
    Get {
        bucket: String,
        reference: String,
        #[arg(short = 'o', long)]
        out: Option<PathBuf>,
        #[arg(long)]
        range: Option<String>,
    },
    Tag {
        bucket: String,
        reference: String,
        #[arg(long)]
        add: Vec<String>,
        #[arg(long)]
        remove: Vec<String>,
    },
    Rename {
        bucket: String,
        reference: String,
        name: String,
    },
    Rm {
        bucket: String,
        reference: String,
    },
    Conflicts {
        bucket: String,
    },
    /// Keep the displayed head and supersede concurrent copies.
    Resolve {
        bucket: String,
        reference: String,
    },
    /// Review or decide all held deletions for this bucket.
    Held {
        bucket: String,
        #[arg(value_parser=["accept","reject"])]
        decision: Option<String>,
    },
    Trash {
        bucket: String,
    },
    Restore {
        bucket: String,
        reference: String,
    },
    Versions {
        bucket: String,
        reference: String,
    },
    Revert {
        bucket: String,
        reference: String,
        version: String,
    },
    Mkdir {
        bucket: String,
        name: String,
    },
    Symlink {
        bucket: String,
        name: String,
        target: String,
    },
    Attr {
        bucket: String,
        reference: String,
        #[arg(long)]
        mode: Option<u32>,
        #[arg(long)]
        mtime: Option<i64>,
    },
}

#[derive(Subcommand)]
enum PolicyAction {
    /// Change one or more fields such as copies=3 or version_days=off.
    Set {
        #[arg(required = true)]
        fields: Vec<String>,
    },
}

impl Policy {
    fn update(&mut self, fields: Vec<String>) -> Result<()> {
        for entry in fields {
            let (key, value) = entry.split_once('=').context("expected field=value")?;
            match key {
                "copies" => self.copies = value.parse()?,
                "trash_days" => self.trash_days = value.parse()?,
                "version_days" => {
                    self.version_days = if value == "off" { -1 } else { value.parse()? }
                }
                "symlinks" => self.symlinks = value.to_owned(),
                "nested_repos" => self.nested_repos = value.to_owned(),
                "ignore" => {
                    self.ignore = value
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .collect()
                }
                "hold_min_count" => self.hold_min_count = value.parse()?,
                "hold_min_percent" => self.hold_min_percent = value.parse()?,
                _ => bail!("unknown policy field {key}"),
            }
        }
        self.version = self
            .version
            .checked_add(1)
            .context("policy version exhausted")?;
        Ok(())
    }
}

impl Bucket {
    pub async fn run(self) -> Result<()> {
        use Action::*;
        let root = self.selection.root()?;
        let client = Client::open(&root).await?;
        let signer = || circle::owner_signer(&root, self.passphrase_file.as_deref());
        let get = async |url: String| client.json(Method::GET, &url, Value::Null).await;
        let post = async |b: String, tail: &'static str, data: Value| {
            client.json(Method::POST, &path(&b, tail, &[]), data).await
        };
        let reply = match self.command {
            Scrub { bucket } => {
                client
                    .json(
                        Method::POST,
                        "/v0/scrub",
                        json!({"bucket":bucket.unwrap_or_default()}),
                    )
                    .await?
            }
            Reclaim { dry_run } => {
                client
                    .json(Method::POST, "/v0/reclaim", json!({"dry_run":dry_run}))
                    .await?
            }
            Mount {
                bucket: Some(bucket),
                dir: Some(dir),
                write,
            } => {
                client
                    .json(
                        Method::POST,
                        "/v0/mounts",
                        json!({"bucket":bucket,"dir":std::path::absolute(dir)?,"write":write}),
                    )
                    .await?
            }
            Mount { .. } => get("/v0/mounts".into()).await?,
            Unmount { dir } => {
                client
                    .json(
                        Method::POST,
                        "/v0/mounts/remove",
                        json!({"dir":std::path::absolute(dir)?}),
                    )
                    .await?
            }
            Recover { approve } => {
                let pending = get("/v0/recovery".into()).await?;
                if let Some(digest) = approve {
                    let items: Vec<bucket::Review> = serde_json::from_value(pending)?;
                    let item = items
                        .into_iter()
                        .find(|item| item.digest == digest)
                        .context("unknown or stale review digest")?;
                    let (owner, key) = signer()?;
                    client
                        .json(Method::POST, "/v0/recovery", item.sign(&owner, &key)?)
                        .await?
                } else {
                    pending
                }
            }
            Status => get("/v0/status".to_string()).await?,
            Signed { bucket } => get(path(&bucket, "signed", &[])).await?,
            List => get("/v0/buckets".to_string()).await?,
            Create { name } => {
                let (owner, key) = signer()?;
                let (genesis, policy) = bucket::create(&key, owner, name)?;
                client
                    .json(
                        Method::POST,
                        "/v0/buckets",
                        json!({
                            "genesis_b64":B64.encode(genesis),"policy_b64":B64.encode(policy)
                        }),
                    )
                    .await?
            }
            Policy { bucket, action } => {
                let url = path(&bucket, "policy", &[]);
                let current = get(url.clone()).await?;
                if let Some(PolicyAction::Set { fields }) = action {
                    let mut p: bucket::Policy = serde_json::from_value(current)?;
                    p.update(fields)?;
                    let (_, key) = signer()?;
                    client
                        .json(
                            Method::PUT,
                            &url,
                            json!({"policy_b64":B64.encode(p.sign(&key)?)}),
                        )
                        .await?
                } else {
                    current
                }
            }
            Place {
                bucket,
                rescan: true,
                ..
            } => {
                let current = get(path(&bucket, "sub", &[])).await?;
                let dir = current["folder"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .context("no folder placement")?;
                client
                    .json(Method::POST, "/v0/folders/rescan", json!({"dir":dir}))
                    .await?
            }
            Place {
                bucket,
                mode: Some(mode),
                dir,
                keep,
                at,
                ..
            } if mode == "folder" => {
                ensure!(
                    keep.is_none() && at.is_none(),
                    "folder placement does not accept --at or --keep"
                );
                let dir = std::path::absolute(dir.context("folder placement needs a directory")?)?;
                client
                    .json(
                        Method::POST,
                        "/v0/folders",
                        json!({"bucket":bucket,"dir":dir}),
                    )
                    .await?
            }
            Place {
                bucket,
                mode: Some(mode),
                keep,
                at,
                dir,
                ..
            } => {
                ensure!(dir.is_none(), "a directory requires folder mode");
                ensure!(
                    keep.is_none() || mode == "cache",
                    "--keep applies to cache placements"
                );
                ensure!(
                    at.is_none() || mode != "none",
                    "--at requires cache or full"
                );
                post(bucket, "sub", json!({"mode":mode,"keep":keep,"root":at})).await?
            }
            Place {
                bucket, mode: None, ..
            } => get(path(&bucket, "sub", &[])).await?,
            Project { bucket, dir } => {
                post(bucket, "project", json!({"dir":std::path::absolute(dir)?})).await?
            }
            Put {
                bucket,
                file,
                name,
                tags,
            } => {
                ensure!(
                    file.as_os_str() != "-" || name.is_some(),
                    "stdin requires --name"
                );
                let name = name
                    .or_else(|| file.file_name()?.to_str().map(str::to_owned))
                    .context("invalid file name")?;
                client
                    .upload(
                        Method::POST,
                        &path(
                            &bucket,
                            "objects",
                            &[("name", &name), ("tags", &tags.join(","))],
                        ),
                        &file,
                    )
                    .await?
            }
            Replace {
                bucket,
                reference,
                file,
            } => {
                client
                    .upload(
                        Method::PUT,
                        &path(&bucket, "content", &[("ref", &reference)]),
                        &file,
                    )
                    .await?
            }
            Ls { bucket, tags } => {
                get(path(&bucket, "objects", &[("tags", &tags.join(","))])).await?
            }
            Get {
                bucket,
                reference,
                out,
                range,
            } => {
                return client
                    .download(
                        &path(&bucket, "content", &[("ref", &reference)]),
                        range,
                        out.as_deref(),
                    )
                    .await;
            }
            Tag {
                bucket,
                reference,
                add,
                remove,
            } => {
                post(
                    bucket,
                    "tag",
                    json!({"ref":reference,"add":add,"remove":remove}),
                )
                .await?
            }
            Rename {
                bucket,
                reference,
                name,
            } => post(bucket, "rename", json!({"ref":reference,"name":name})).await?,
            Rm { bucket, reference } => post(bucket, "rm", json!({"ref":reference})).await?,
            Conflicts { bucket } => get(path(&bucket, "conflicts", &[])).await?,
            Resolve { bucket, reference } => {
                post(bucket, "resolve", json!({"ref":reference})).await?
            }
            Held {
                bucket,
                decision: None,
            } => get(path(&bucket, "held", &[])).await?,
            Held {
                bucket,
                decision: Some(action),
            } => {
                let endpoint = if action == "accept" {
                    "held/accept"
                } else {
                    "held/reject"
                };
                post(bucket, endpoint, json!({})).await?
            }
            Trash { bucket } => get(path(&bucket, "trash", &[])).await?,
            Restore { bucket, reference } => {
                post(bucket, "restore", json!({"ref":reference})).await?
            }
            Versions { bucket, reference } => {
                get(path(&bucket, "versions", &[("ref", &reference)])).await?
            }
            Revert {
                bucket,
                reference,
                version,
            } => post(bucket, "revert", json!({"ref":reference,"version":version})).await?,
            Mkdir { bucket, name } => {
                post(bucket, "entries", json!({"name":name,"kind":"dir"})).await?
            }
            Symlink {
                bucket,
                name,
                target,
            } => {
                post(
                    bucket,
                    "entries",
                    json!({"name":name,"kind":"symlink","target":target}),
                )
                .await?
            }
            Attr {
                bucket,
                reference,
                mode,
                mtime,
            } => {
                post(
                    bucket,
                    "attr",
                    json!({"ref":reference,"mode":mode,"mtime":mtime}),
                )
                .await?
            }
        };
        println!("{reply:#}");
        Ok(())
    }
}
