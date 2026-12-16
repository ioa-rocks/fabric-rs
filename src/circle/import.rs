//! One-shot import for a non-owner gate. Never point native application
//! storage at Go data or publish a workspace before validation completes.
use super::{Card, config, files};
use crate::{auth, mesh::store, state::lock_device};
use anyhow::{Context, Result, ensure};
use clap::Args;
use libp2p::{Multiaddr, PeerId};
use rustix::fs::{CWD, RenameFlags, renameat_with};
use std::{
    fs::{self, File},
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::PathBuf,
};
use zeroize::Zeroizing;

#[derive(Args)]
pub struct Gate {
    /// Existing Go input directory.
    #[arg(long)]
    from: PathBuf,
    /// Rust mesh store from the bounded trial, including mesh.cbor.
    #[arg(long)]
    trial_store: PathBuf,
    /// New native workspace. Its parent must exist.
    #[arg(long)]
    state: PathBuf,
    /// Expected gate PeerId from an independent observer.
    #[arg(long)]
    peer: PeerId,
    /// Active member allowed to manage the queue.
    #[arg(long)]
    queue_admin: PeerId,
    /// Validate a temporary snapshot without stopping Go or installing keys.
    #[arg(long)]
    check: bool,
}

impl Gate {
    pub fn run(self) -> Result<()> {
        let input = self.from.canonicalize()?;
        let trial = self.trial_store.canonicalize()?;
        let dest = std::path::absolute(&self.state)?;
        let parent = dest
            .parent()
            .context("missing workspace parent")?
            .canonicalize()?;
        ensure!(
            !parent.starts_with(&input) && !parent.starts_with(&trial),
            "choose a separate workspace"
        );
        ensure!(!dest.try_exists()?, "workspace already exists");
        ensure!(
            fs::read_dir(input.join("circles"))?.count() == 1,
            "expected a single-circle gate"
        );
        let _device = if self.check {
            None
        } else {
            Some(lock_device(&input)?)
        };
        let previous = File::open(&trial)?;
        previous.try_lock().context("trial store in use")?;
        let stage = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(&parent)?;
        let dir = stage.path().join("store");
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        files::write(
            &dir.join("mesh.cbor"),
            &fs::read(trial.join("mesh.cbor"))?,
            false,
        )?;
        let (mut state, ledger, device) = store::import_gate(&input, &dir)?;
        ensure!(
            device.public().to_peer_id() == self.peer,
            "unexpected gate identity"
        );
        let live = ledger.live(auth::now()?);
        ensure!(
            live.contains_key(&self.queue_admin),
            "operator is not a current member"
        );
        ensure!(state.queue_host, "input is not a gate");
        state.queue_admin = Some(self.queue_admin.to_string());
        state.relay = true;
        state.listed = true;
        config::validate(&state, self.peer)?;
        let (_, circle) = crate::state::State::open(&input)?;
        ensure!(
            !input.join("namespace.key.age").try_exists()?
                && !circle.join("user.key.age").try_exists()?,
            "owner keys require a separate migration"
        );
        let card: Card = serde_json::from_slice(&fs::read(circle.join("config.json"))?)?;
        card.validate()?;
        let listeners = state
            .listen_addrs
            .iter()
            .map(|s| s.parse())
            .collect::<Result<Vec<Multiaddr>, _>>()?;
        if self.check {
            println!(
                "Verified gate {}, {} live members, {} listeners",
                self.peer,
                live.len(),
                listeners.len()
            );
            return Ok(());
        }

        let root = stage.path();
        files::write(
            &root.join("identity.key"),
            &Zeroizing::new(device.to_protobuf_encoding()?),
            false,
        )?;
        let workspace = files::Workspace::open(root, false)?;
        workspace.install(&card, &ledger, &listeners, None)?;
        files::write(
            &workspace.node.join("config.json"),
            &serde_json::to_vec_pretty(&state)?,
            true,
        )?;
        workspace.load()?;
        File::open(root)?.sync_all()?;
        renameat_with(CWD, root, CWD, &dest, RenameFlags::NOREPLACE)?;
        let _ = stage.keep();
        File::open(parent)?.sync_all()?;
        println!("Imported gate {} into {}", self.peer, dest.display());
        Ok(())
    }
}
