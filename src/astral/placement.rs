//! An explicit local install and an independently pinned circle signature
//! are both required. The manifest carries public routing information only.
use super::{
    credential::hex,
    journal::{Journal, ordered::project},
};
use crate::{auth, mesh::ledger::Ledger};
use anyhow::{Context, Result, ensure};
use fabric_replica::ordered::Coordinated;
use libp2p::{Multiaddr, PeerId, identity::Keypair};
use rusqlite::{Connection, OpenFlags, params};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::Path,
};

const KIND: &str = "ioa.astral.ordered-placement.v1";
const FILE: &str = "ordered.sqlite";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Manifest {
    kind: String,
    pub circle: String,
    pub subject: String,
    pub journal: String,
    pub gates: [String; 3],
    accepts: Vec<String>,
}

pub(crate) fn read(path: &Path) -> Result<Vec<u8>> {
    super::credential::read_proof(path)
}

impl Manifest {
    pub(crate) fn new(
        ledger: &Ledger,
        subject: String,
        gates: Vec<Multiaddr>,
        accepts: Vec<String>,
    ) -> Result<Self> {
        let mut nonce = [0; 32];
        getrandom::fill(&mut nonce).map_err(|e| anyhow::anyhow!("{e}"))?;
        let gates: [Multiaddr; 3] = gates
            .try_into()
            .map_err(|_| anyhow::anyhow!("expected three gates"))?;
        let m = Self {
            kind: KIND.into(),
            circle: ledger.root.clone(),
            subject,
            accepts,
            journal: hex(&nonce)[..32].into(),
            gates: gates.map(|g| g.to_string()),
        };
        for id in m.voters()? {
            m.authorize(ledger, id)?;
        }
        Ok(m)
    }

    pub fn verify(raw: &[u8], root: &str) -> Result<Self> {
        let (_, m): (_, Self) = auth::signed(raw, root)?;
        ensure!(
            m.kind == KIND
                && m.circle == root
                && m.subject.starts_with("subject:")
                && m.subject.len() > 8
                && m.journal.len() == 32
                && m.journal.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid ordered placement"
        );
        m.voters()?;
        Ok(m)
    }

    pub fn voters(&self) -> Result<[PeerId; 3]> {
        let [a, b, c] = self
            .gates
            .each_ref()
            .map(|text| crate::autorelay::split_pin(text.parse()?).map(|v| v.0));
        let ids = [a?, b?, c?];
        ensure!(
            ids[0] != ids[1] && ids[1] != ids[2] && ids[2] != ids[0],
            "duplicate voter"
        );
        Ok(ids)
    }

    pub fn authorize(&self, ledger: &Ledger, id: PeerId) -> Result<()> {
        ensure!(
            ledger.root == self.circle && ledger.signer() == self.circle,
            "ordered circle signer changed"
        );
        let now = auth::now()?;
        let live = ledger.live(now);
        let member = live.get(&id).context("inactive ordered voter")?;
        for verb in ["host", "read"] {
            ledger.authorize(
                &member.chain,
                &member.did,
                "subject",
                &self.subject,
                verb,
                now,
            )?;
        }
        Ok(())
    }

    fn open(&self, db: Connection, id: PeerId, create: bool) -> Result<Coordinated> {
        let open = if create {
            Coordinated::create
        } else {
            Coordinated::resume
        };
        open(
            db,
            &format!("{}/{}", self.circle, self.subject),
            &self.journal,
            self.voters()?.map(|id| id.to_string()),
            &id.to_string(),
            project,
        )
    }
}

pub(crate) fn install(dir: &Path, ledger: &Ledger, key: &Keypair, raw: &[u8]) -> Result<()> {
    let m = Manifest::verify(raw, &ledger.root)?;
    let local = key.public().to_peer_id();
    ensure!(m.voters()?.contains(&local), "not a pinned voter");
    m.authorize(ledger, local)?;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    ensure!(
        dir.metadata()?.mode() & 0o077 == 0,
        "Astral directory must be private"
    );
    ensure!(
        !dir.join(FILE).try_exists()?,
        "ordered voter already installed"
    );
    let ordinary = dir.join("journal.sqlite");
    if ordinary.try_exists()? {
        Journal::open(&ordinary, key.clone())?.reserve_ordered(&m.subject)?;
    }
    let file = tempfile::NamedTempFile::new_in(dir)?;
    let db = Journal::open(file.path(), key.clone())?.db;
    db.execute_batch("CREATE TABLE placement_manifest (raw BLOB NOT NULL)")?;
    db.execute("INSERT INTO placement_manifest VALUES(?1)", [raw])?;
    db.execute(
        "INSERT INTO subjects(id,circle,name,delivery,accepts,created,touched,idle,capacity,spread)
        VALUES(1,?1,?2,'board',?3,0,0,0,0,0)",
        params![m.circle, m.subject, serde_json::to_string(&m.accepts)?],
    )?;
    db.execute("INSERT INTO boards VALUES(1,?1)", [&m.journal])?;
    let voter = m.open(db, local, true)?;
    voter
        .local_view()
        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    drop(voter);
    file.as_file().sync_all()?;
    file.persist_noclobber(dir.join(FILE))?;
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}

pub(super) fn load(dir: &Path, root: &str, id: PeerId) -> Result<Option<(Manifest, Coordinated)>> {
    let path = dir.join(FILE);
    if !path.try_exists()? {
        return Ok(None);
    }
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    db.execute_batch("PRAGMA foreign_keys=ON;")?;
    let raw: Vec<u8> = db.query_row("SELECT raw FROM placement_manifest", [], |r| r.get(0))?;
    let m = Manifest::verify(&raw, root)?;
    let node = m.open(db, id, false)?;
    Ok(Some((m, node)))
}
