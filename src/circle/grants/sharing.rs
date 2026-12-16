//! Public grants. Check this device's identity against
//! the held roster or an explicit proof anchored by the signed grant.
use crate::{
    astral::credential::hex,
    auth,
    authority::{Assertion, Chain, Resource},
    circle::{files::Workspace, issue, keys, selection},
    mesh::ledger::{Ledger, Operation},
    wire::MAX_HELLO,
};
use anyhow::{Context, Result, bail, ensure};
use clap::Args;
use serde_bytes::ByteBuf;
use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};

#[derive(Args)]
pub(in crate::circle) struct Share {
    /// Recipient's Ed25519 did:key (standalone signer or stable circle DID).
    #[arg(long, visible_alias = "aud")]
    to: String,
    /// One subject:<name> or bucket:<ID>. A final star matches a prefix.
    #[arg(long, visible_alias = "resource")]
    res: String,
    #[arg(long, visible_alias = "verb", required = true, value_delimiter = ',')]
    verbs: Vec<String>,
    /// Allow one level of publisher delegation on this exact board journal.
    #[arg(long, value_name = "JOURNAL")]
    delegate_board: Option<String>,
    #[arg(long, default_value_t = 90, value_parser = clap::value_parser!(u64).range(1..=400))]
    days: u64,
    #[arg(long, default_value = "")]
    pub(super) label: String,
    #[arg(long)]
    pub(super) out: PathBuf,
}

#[derive(Args)]
pub(in crate::circle) struct Verify {
    /// A signed public CBOR statement.
    file: PathBuf,
    /// Signed CBOR identity for this device from a circle not held here.
    #[arg(long)]
    identity: Option<PathBuf>,
    /// A concrete subject:<name> or bucket:<ID>.
    #[arg(long)]
    res: String,
    #[arg(long)]
    verb: String,
}

fn resource(owner: &str, text: &str, pattern: bool) -> Result<Resource> {
    let (kind, value) = text
        .split_once(':')
        .context("expected subject:<name> or bucket:<ID>")?;
    let name = match kind {
        "subject" => {
            super::subject(text, pattern)?;
            text
        }
        "bucket" => {
            let prefix = if pattern {
                value.strip_suffix('*').unwrap_or(value)
            } else {
                value
            };
            ensure!(
                !value.is_empty() && !prefix.contains('*') && !prefix.chars().any(char::is_control),
                "invalid bucket ID or pattern"
            );
            value
        }
        _ => bail!("expected subject:<name> or bucket:<ID>"),
    };
    Ok(Resource {
        sub: owner.into(),
        kind: kind.into(),
        name: name.into(),
    })
}

fn check_verb(res: &Resource, verb: &str) -> Result<()> {
    ensure!(
        matches!(
            (res.kind.as_str(), verb),
            ("subject", "read" | "publish" | "claim" | "ack")
                | ("bucket", "sync" | "write" | "blob")
        ),
        "unsupported {} verb",
        res.kind
    );
    Ok(())
}

impl Share {
    pub(super) fn issue(
        &self,
        ledger: &Ledger,
        path: &Path,
        pass: Option<&Path>,
    ) -> Result<ByteBuf> {
        ensure!(!self.out.try_exists()?, "output already exists");
        auth::key(&self.to)?;
        ensure!(
            self.to != ledger.root && self.to != ledger.signer(),
            "expected a recipient distinct from the issuing circle"
        );
        let (res, del) = if let Some(journal) = &self.delegate_board {
            ensure!(
                self.verbs == ["publish"],
                "only publish can be delegated on a board"
            );
            (
                crate::astral::delegation::board_resource(&ledger.root, &self.res, journal)?,
                1,
            )
        } else {
            let res = resource(&ledger.root, &self.res, true)?;
            for verb in &self.verbs {
                check_verb(&res, verb)?;
            }
            (res, 0)
        };
        let signer = keys::owner(path, ledger.signer(), pass)?;
        let now = auth::now()?;
        let raw = issue::sign(
            &signer,
            Assertion {
                v: 2,
                typ: "assert".into(),
                iss: keys::did(&signer)?,
                sub: ledger.root.clone(),
                aud: self.to.clone(),
                iat: now,
                nbf: now,
                exp: now + self.days * 86400,
                prf: ledger.keys.proof(),
                res: vec![res],
                verbs: self.verbs.clone(),
                del,
                acks: vec![],
                meta: None,
                nonce: issue::nonce()?,
            },
        )?;
        ensure!(raw.len() <= MAX_HELLO, "oversized grant");
        Ok(raw)
    }
}

fn read_proof(path: &Path) -> Result<Vec<u8>> {
    let mut raw = vec![];
    File::open(path)?
        .take(MAX_HELLO as u64 + 1)
        .read_to_end(&mut raw)?;
    ensure!(raw.len() <= MAX_HELLO, "oversized proof");
    Ok(raw)
}

impl Verify {
    pub(super) fn run(&self, home: &Path, workspace: &Workspace, owner: &Ledger) -> Result<()> {
        let res = resource(&owner.root, &self.res, false)?;
        check_verb(&res, &self.verb)?;
        let grant = Chain::verify_with(&read_proof(&self.file)?, &owner.root, &owner.keys)?;
        let anchor = &grant.leaf().terms.aud;
        ensure!(*anchor != owner.root, "expected another circle");
        let held = selection::held(home)?;
        ensure!(
            held.iter().any(|c| c.did == owner.root && !c.retired),
            "resource circle retired"
        );
        let did = workspace.did()?;
        let op = Operation {
            owner: &owner.root,
            kind: &res.kind,
            name: &res.name,
            verb: &self.verb,
            now: auth::now()?,
        };
        let via = if let Some(recipient) = held.iter().find(|c| c.did == *anchor) {
            ensure!(!recipient.retired, "recipient circle retired");
            ensure!(
                self.identity.is_none(),
                "use the held circle's current roster"
            );
            let other = Workspace::open(&recipient.root, false)?;
            ensure!(did == other.did()?, "different recipient device");
            let (_, ledger, _) = other.load()?;
            owner.authorize_shared(&grant, &ledger, workspace.device.public().to_peer_id(), op)?;
            &recipient.label
        } else {
            let path = self
                .identity
                .as_ref()
                .context("unheld recipient needs --identity")?;
            owner.authorize_foreign(&grant, &read_proof(path)?, &did, op)?;
            eprintln!("Offline proof only. Foreign revocations and newer admissions are unknown.");
            anchor
        };
        println!("Allowed {} via {} for {}", hex(&grant.leaf().id), via, did);
        Ok(())
    }
}
