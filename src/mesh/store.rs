//! A single writer owns one Rust snapshot. Go state is input only.
use super::{
    addresses::{Book, Cached},
    ledger::{CircleSet, Ledger},
};
use crate::{auth, authority::history::Retired, state::State};
use anyhow::{Context, Result, ensure};
use libp2p::{PeerId, identity::Keypair};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;
use std::{
    fs::{self, File},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;

#[derive(Serialize, Deserialize)]
struct Snapshot {
    version: u8,
    device: String,
    circle: CircleSet,
    records: Vec<Cached>,
}

pub(super) struct Store {
    dir: PathBuf,
    directory: File,
    pub key: Keypair,
    pub local: PeerId,
    pub ledger: Ledger,
    pub book: Book,
    journal: Option<Journal>,
}

fn list(path: PathBuf) -> Result<Vec<ByteBuf>> {
    if !path.try_exists()? {
        return Ok(vec![]);
    }
    Ok(auth::decode::<Option<Vec<ByteBuf>>>(&fs::read(path)?)?.unwrap_or_default())
}

pub(crate) fn load_snapshot(dir: &Path, local: PeerId, ledger: &mut Ledger) -> Result<Vec<Cached>> {
    let path = dir.join("mesh.cbor");
    if !path.try_exists()? {
        return Ok(vec![]);
    }
    let snapshot: Snapshot = auth::decode(&fs::read(path)?).context("reading Rust snapshot")?;
    ensure!(
        snapshot.version == 1 && snapshot.device == local.to_string(),
        "store version or device mismatch"
    );
    ledger.load(snapshot.circle)?;
    Ok(snapshot.records)
}

// Native CLI writers publish a complete roster by atomic rename. Keep the
// last file open so the filesystem cannot recycle its inode between polls.
struct Journal {
    path: PathBuf,
    previous: Option<File>,
}

impl Journal {
    fn refresh(&mut self, ledger: &mut Ledger) -> Result<bool> {
        use std::os::unix::fs::MetadataExt;
        let file = File::open(&self.path)?;
        if let Some(previous) = &self.previous
            && previous.metadata()?.ino() == file.metadata()?.ino()
        {
            return Ok(false);
        }
        let mut bytes = vec![];
        std::io::Read::read_to_end(&mut &file, &mut bytes)?;
        ledger.load(auth::decode(&bytes)?)?;
        self.previous = Some(file);
        Ok(true)
    }
}

impl Store {
    pub fn refresh(&mut self) -> Result<bool> {
        match &mut self.journal {
            Some(journal) => journal.refresh(&mut self.ledger),
            None => Ok(false),
        }
    }

    pub fn open(input: &Path, dir: &Path, native: bool) -> Result<(Self, State)> {
        let (state, circle) = State::open(input)?;
        let root = &state.namespace_did;
        let key = Keypair::from_protobuf_encoding(&fs::read(input.join("device.key"))?)?;
        let local = key.public().to_peer_id();
        let own = fs::read(input.join("cert.cbor"))?;
        // Check the nearest existing ancestor before creating any directory.
        let requested = std::path::absolute(dir)?;
        let ancestor = requested
            .ancestors()
            .find(|p| p.exists())
            .context("invalid store directory")?;
        ensure!(
            !ancestor.canonicalize()?.starts_with(input.canonicalize()?),
            "store must be outside Go state"
        );
        let suffix = requested.strip_prefix(ancestor)?;
        ensure!(
            !suffix
                .components()
                .any(|c| c == std::path::Component::ParentDir),
            "ambiguous store location"
        );
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
        let dir = dir.canonicalize()?;
        ensure!(
            !dir.starts_with(input.canonicalize()?),
            "store must be outside Go state"
        );
        let lock = File::open(&dir)?;
        lock.try_lock().context("Rust store already in use")?;
        let mut ledger = Ledger::new(root.clone());
        ledger.name = state.circle_name.clone();
        let mut book = Book::default();
        for cached in load_snapshot(&dir, local, &mut ledger)? {
            book.insert(Book::parse(&cached.raw)?, cached);
        }
        let mut journal = native.then(|| Journal {
            path: input.join("roster.cbor"),
            previous: None,
        });
        if let Some(journal) = &mut journal {
            journal.refresh(&mut ledger)?;
        }
        ledger.load(CircleSet {
            did: root.clone(),
            a: list(circle.join("devices.cbor"))?,
            r: list(circle.join("revocations.cbor"))?,
            h: list(circle.join("handovers.cbor"))?,
        })?;
        match ledger.admission(&own) {
            Ok(admission) => {
                ensure!(admission.peer == local, "device key mismatch");
                ledger.admit(admission, own.into());
            }
            Err(e) if e.is::<Retired>() => (),
            Err(e) => return Err(e),
        }
        let now = auth::now()?;
        ledger.prune(now);
        let live = ledger.live(now);
        for raw in list(input.join("records.cbor"))? {
            let record = Book::parse(&raw)?;
            if live.contains_key(&record.peer_id())
                && record.seq() > book.sequence(&record.peer_id())
            {
                book.insert(record, Cached { raw, seen: now });
            }
        }
        let store = Self {
            dir,
            directory: lock,
            key,
            local,
            ledger,
            book,
            journal,
        };
        store.save()?;
        store.ledger.hello(local, now)?;
        Ok((store, state))
    }

    // A failed save is fatal to the runtime. No new authority may be used
    // until both the snapshot and its rename are durable.
    pub fn save(&self) -> Result<()> {
        self.persist(self.ledger.export())
    }

    // A remote peer can send junk or a fork. Only a verified extension
    // can change the ledger.
    pub fn learn_history(&mut self, history: &[ByteBuf]) -> bool {
        let mut changed = false;
        for tip in history {
            match self.ledger.advance(tip) {
                Ok(fresh) => changed |= fresh,
                Err(e) => eprintln!("Ignored handover: {e}"),
            }
        }
        changed
    }

    fn persist(&self, circle: CircleSet) -> Result<()> {
        let mut tmp = NamedTempFile::new_in(&self.dir)?;
        ciborium::into_writer(
            &Snapshot {
                version: 1,
                device: self.local.to_string(),
                circle,
                records: self.book.saved(),
            },
            tmp.as_file_mut(),
        )?;
        tmp.as_file().sync_all()?;
        tmp.persist(self.dir.join("mesh.cbor"))?;
        self.directory.sync_all()?;
        Ok(())
    }
}

/// Reuse the stopped-node reader, including its verification of the trial
/// history and signed address records. Only the new store is writable.
pub(crate) fn import_gate(input: &Path, dir: &Path) -> Result<(State, Ledger, Keypair)> {
    let (store, state) = Store::open(input, dir, false)?;
    Ok((state, store.ledger, store.key))
}
