//! Native workspaces isolate owner actions, the node's startup files and
//! the daemon's own snapshot. Each has exactly one writer.
use super::{Card, keys};
use crate::{
    auth,
    mesh::{ledger::Ledger, store},
    state::State,
};
use anyhow::{Context, Result, ensure};
use libp2p::{Multiaddr, identity::Keypair};
use serde_json::json;
use std::{
    fs::{self, File},
    io::Write,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

pub(super) struct StagedFile {
    file: NamedTempFile,
    directory: File,
    path: PathBuf,
}

impl StagedFile {
    pub fn new(path: &Path, bytes: &[u8]) -> Result<Self> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut tmp = NamedTempFile::new_in(parent)?;
        tmp.write_all(bytes)?;
        tmp.as_file().sync_all()?;
        Ok(Self {
            file: tmp,
            directory: File::open(parent)?,
            path: path.to_owned(),
        })
    }

    pub fn publish(self, replace: bool) -> Result<()> {
        if replace {
            self.file.persist(self.path)?;
        } else {
            self.file.persist_noclobber(self.path)?;
        }
        self.directory.sync_all()?;
        Ok(())
    }
}

pub(crate) fn write(path: &Path, bytes: &[u8], replace: bool) -> Result<()> {
    StagedFile::new(path, bytes)?.publish(replace)
}

pub(super) fn save(path: &Path, ledger: &Ledger) -> Result<()> {
    let mut bytes = Vec::new();
    ciborium::into_writer(&ledger.export(), &mut bytes)?;
    ensure!(
        bytes.len() < crate::wire::MAX_SYNC,
        "roster exceeds sync limit"
    );
    write(&path.join("roster.cbor"), &bytes, true)
}

pub(super) struct Workspace {
    lock: File,
    pub home: Option<PathBuf>,
    pub root: PathBuf,
    pub node: PathBuf,
    pub device: Keypair,
}

impl Workspace {
    pub fn open(root: &Path, create: bool) -> Result<Self> {
        if create {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(root)?;
        }
        let lock = File::open(root)?;
        lock.try_lock()
            .context("another circle operation is in progress")?;
        let path = root.join("identity.key");
        if create && !path.try_exists()? {
            ensure!(
                fs::read_dir(root)?.next().is_none(),
                "use an empty Rust workspace"
            );
            let key = Keypair::generate_ed25519();
            write(&path, &Zeroizing::new(key.to_protobuf_encoding()?), false)?;
        }
        let device = Keypair::from_protobuf_encoding(&Zeroizing::new(fs::read(path)?))?;
        Ok(Self {
            lock,
            home: None,
            root: root.to_owned(),
            node: root.join("node"),
            device,
        })
    }

    pub fn install(
        &self,
        card: &Card,
        ledger: &Ledger,
        listen: &[Multiaddr],
        owner: Option<&[u8]>,
    ) -> Result<()> {
        ensure!(!self.node.try_exists()?, "workspace already enrolled");
        card.validate()?;
        let peer = self.device.public().to_peer_id();
        let live = ledger.live(auth::now()?);
        let current = live
            .get(&peer)
            .context("no live admission for this device")?;
        let cert = ledger.raw(&current.id)?;
        let staged = tempfile::Builder::new()
            .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .tempdir_in(&self.root)?;
        let dir = staged.path();
        fs::hard_link(self.root.join("identity.key"), dir.join("device.key"))?;
        let circle = dir.join("circles").join(&card.name);
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&circle)?;
        write(
            &circle.join("config.json"),
            &serde_json::to_vec_pretty(card)?,
            false,
        )?;
        if let Some(cipher) = owner {
            write(&super::rotation::container(&circle, ledger), cipher, false)?;
        }
        write(&circle.join("device.attestation"), cert, false)?;
        write(&dir.join("cert.cbor"), cert, false)?;
        save(dir, ledger)?;
        let config = json!({
            "namespace_did":card.did, "name":current.name, "subnet":card.prefix,
            "listen_addrs":listen.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "bootstrap":card.gates,
        });
        write(
            &dir.join("config.json"),
            &serde_json::to_vec_pretty(&config)?,
            false,
        )?;
        File::open(dir.join("circles"))?.sync_all()?;
        // An approval or key prompt can take minutes. Verify uniqueness
        // again under the home lock immediately before publishing.
        let guard = self.home.as_ref().map(File::open).transpose()?;
        if let (Some(lock), Some(home)) = (guard.as_ref(), self.home.as_ref()) {
            lock.try_lock()
                .context("another circle operation is in progress")?;
            ensure!(
                !super::selection::held(home)?
                    .iter()
                    .any(|c| c.did == card.did),
                "circle already installed"
            );
        }
        fs::rename(dir, &self.node)?;
        self.lock.sync_all()?;
        Ok(())
    }

    pub fn load(&self) -> Result<(Card, Ledger, PathBuf)> {
        let (state, dir) = State::open(&self.node)?;
        let card: Card = serde_json::from_slice(&fs::read(dir.join("config.json"))?)?;
        card.validate()?;
        ensure!(
            state.namespace_did == card.did && dir.ends_with(&card.name),
            "circle configuration mismatch"
        );
        let mut ledger = Ledger::new(card.did.clone());
        ledger.name = card.name.clone();
        ledger.load(auth::decode(&fs::read(self.node.join("roster.cbor"))?)?)?;
        let peer = self.device.public().to_peer_id();
        store::load_snapshot(&self.root.join("store"), peer, &mut ledger)?;
        ledger.prune(auth::now()?);
        // A compromised issuer can remove this device from all live
        // facts. It must still be possible to install its replacement.
        if !ledger.history().any(|m| m.peer == peer) {
            let original = fs::read(self.node.join("cert.cbor"))?;
            let proof = crate::authority::Chain::verify(&original, &card.did)?;
            ensure!(proof.leaf().peer == peer, "device key mismatch");
        }
        let path = super::rotation::container(&dir, &ledger);
        Ok((card, ledger, path))
    }

    pub fn did(&self) -> Result<String> {
        keys::did(&self.device)
    }
}
