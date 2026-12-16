//! The roster rename commits the rotation. The successor's encrypted
//! container must already be durable when a reader sees the new signer.
use super::{
    apply,
    files::{self, Workspace},
    issue, keys,
};
use crate::{auth, mesh::ledger::Ledger};
use anyhow::{Context, Result, ensure};
use libp2p::identity::Keypair;
use serde::Serialize;
use serde_bytes::ByteBuf;
use std::{
    fs,
    path::{Path, PathBuf},
};

pub(super) fn container(dir: &Path, ledger: &Ledger) -> PathBuf {
    if ledger.signer() == ledger.root {
        return dir.join("user.key.age");
    }
    // Validated Ed25519 DIDs have a base58 suffix.
    dir.join(format!(
        "user-{}.key.age",
        ledger.signer().trim_start_matches("did:key:")
    ))
}

#[derive(Serialize)]
struct Handover<'a> {
    v: u8,
    aud: &'a str,
    iat: u64,
    iss: &'a str,
    prf: Vec<ByteBuf>,
    sub: &'a str,
    typ: &'static str,
    nonce: ByteBuf,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    compromised: bool,
}

pub(super) fn rotate(
    workspace: &Workspace,
    mut ledger: Ledger,
    old_path: &Path,
    file: Option<&Path>,
    compromised: bool,
) -> Result<()> {
    eprintln!(
        "Warning: Go Vault cannot verify successor signatures. Migrate Go Vault peers before rotating."
    );
    let pass = keys::passphrase(file, false)?;
    let old = keys::unlock(
        &fs::read(old_path).context("reading current owner key")?,
        ledger.signer(),
        pass.clone(),
    )?;
    let new = Keypair::generate_ed25519();
    let next = keys::did(&new)?;
    let now = auth::now()?;
    let local = workspace.device.public().to_peer_id();
    let live = ledger.live(now);
    let me = live
        .get(&local)
        .context("rotation requires an active owner device")?;
    ensure!(
        me.chain.links.len() == 1,
        "renew the owner directly before rotation"
    );
    let mut own = me.chain.leaf().terms.clone();
    own.acks = ledger.renewal(local, false)?.1;
    let previous: Vec<_> = live
        .values()
        .map(|m| (m.peer, m.did.clone(), m.name.clone()))
        .collect();

    let tip = issue::sign(
        &old,
        Handover {
            v: 2,
            aud: &next,
            iat: now,
            iss: ledger.signer(),
            prf: ledger.keys.proof(),
            sub: &ledger.root,
            typ: "handover",
            nonce: issue::nonce()?,
            compromised,
        },
    )?;
    ledger.advance(&tip)?;
    own.iss = next.clone();
    own.prf = vec![tip];
    apply(&mut ledger, issue::sign_renewal(&new, own, now)?)?;
    ledger.hello(local, now)?;

    let dir = old_path.parent().context("missing owner directory")?;
    let path = container(dir, &ledger);
    files::write(&path, &keys::encrypt(&new, pass)?, false)?;
    files::save(&workspace.node, &ledger)?;
    println!("Rotated {} to {next}", ledger.root);
    println!(
        "Back up {} and refresh other owner devices from a new export.",
        path.display()
    );
    let current = ledger.live(now);
    for (peer, did, name) in previous {
        if !current.contains_key(&peer) {
            println!("Withdrawn {did} {}", name.escape_default());
        }
    }
    fs::remove_file(old_path).context("rotation committed but retired container remains")?;
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}
