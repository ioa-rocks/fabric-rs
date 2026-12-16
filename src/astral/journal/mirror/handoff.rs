//! Cooperative handoff only. Both peers hash the actual board state as
//! well as the feed checkpoint. Never return a fence before SQLite commit.
mod authority;
mod restore;
use authority::Authority;

use super::{Ledger, Session};
use crate::{
    astral::{model::Request, peer::wire},
    auth,
};
use anyhow::{Context, Result, ensure};
use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD as B64};
use libp2p::identity::Keypair;
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde_json::{Value, json};

pub(in crate::astral::journal) fn fence(
    db: &Connection,
    req: &Request,
) -> Result<Option<(String, String)>> {
    Ok(db
        .query_row(
            "SELECT session,receipt FROM board_fences JOIN subjects ON subject=id
        WHERE circle=?1 AND name=?2",
            [&req.circle, &req.name],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?)
}

impl Session {
    fn digest(&self, db: &Connection, authority: [u8; 32], cut: u64) -> Result<[u8; 32]> {
        let status = self.feed(db, false)?.status(db)?;
        ensure!(
            !self.writing || status.confirmed == Some(status.local),
            "wait for final mirror confirmation"
        );
        let mut h = blake3::Hasher::new_derive_key("ioa.astral.handoff.v1");
        // Compare circle revocations and key history independently of
        // board-local publisher withdrawals. Admissions may differ.

        h.update(&wire::encode(&(
            &self.circle,
            &self.name,
            &self.id,
            &self.source,
            &self.mirror,
            cut,
            authority,
        ))?);
        h.update(&status.local.encode());
        self.visit(db, cut, |change| {
            let bytes = wire::encode(&change)?;
            h.update(&(bytes.len() as u64).to_be_bytes());
            h.update(&bytes);
            Ok(())
        })?;
        Ok(*h.finalize().as_bytes())
    }

    fn finish(&self, tx: &Transaction<'_>) -> Result<()> {
        self.feed(tx, false)?.forget(tx)?;
        tx.execute("DELETE FROM mirror_sessions WHERE session=?1", [&self.id])?;
        Ok(())
    }
}

// Tokens carry a cutoff, authority digest and signature. The verifier reconstructs
// every signed field from its own session, authority and SQL projection.
fn sign(
    device: &Keypair,
    domain: &[u8],
    cut: u64,
    authority: &[u8; 32],
    digest: &[u8; 32],
) -> Result<String> {
    let sig = device.sign(&[domain, digest].concat())?;
    Ok(B64.encode([cut.to_be_bytes().as_slice(), authority, &sig].concat()))
}

const READY: &[u8] = b"ioa.astral.ready.v1\0";
const FENCED: &[u8] = b"ioa.astral.fenced.v1\0";

pub(super) fn run(
    tx: &Transaction<'_>,
    device: &Keypair,
    ledger: &Ledger,
    op: &str,
    req: &Request,
    at: u64,
) -> Result<Value> {
    if let Some((session, receipt)) = fence(tx, req)? {
        ensure!(
            op == "mirror-fence" && session == req.journal,
            "board already fenced"
        );
        return Ok(json!({"receipt":receipt}));
    }
    // Retrying promotion after a lost response must not replay the snapshot.
    if op=="mirror-promote" && let Some(journal)=tx.query_row(
        "SELECT journal FROM board_predecessors JOIN boards USING(subject) JOIN active_subjects ON subject=id
         WHERE circle=?1 AND name=?2 AND session=?3 AND receipt=?4",
        params![req.circle, req.name,req.journal,req.value],
        |row| row.get::<_,String>(0),
    ).optional()? {
        return Ok(json!({"journal":journal,"writer":device.public().to_peer_id().to_string()}));
    }
    let s = Session::find(tx, &req.name)?.context("no mirror configured")?;
    ensure!(
        s.id == req.journal && s.writing == (op == "mirror-fence"),
        "wrong session or role"
    );
    let peer = s.endpoints().1.parse()?;
    s.authorize(ledger, device.public().to_peer_id(), peer, at)?;
    let current = Authority::current(ledger);
    if op == "mirror-prepare" {
        tx.execute_batch("SAVEPOINT trial")?;
        s.restore(tx, at)?;
        let digest = s.digest(tx, current.digest(), at)?;
        tx.execute_batch("ROLLBACK TO trial; RELEASE trial")?;
        current.remember(tx, &s)?;
        return Ok(json!({"ready": sign(device, READY, at, &current.digest(), &digest)?}));
    }
    let bytes = B64.decode(&req.value)?;
    ensure!(bytes.len() == 104, "invalid handoff token");
    let cut = u64::from_be_bytes(bytes[..8].try_into()?);
    ensure!(cut <= at, "handoff from the future");
    let authority = bytes[8..40].try_into()?;
    if s.writing {
        ensure!(
            current.digest() == authority,
            "circle authority changed, prepare again"
        );
    } else {
        current.check(tx, &s, authority)?;
        s.restore(tx, at)?;
    }
    let digest = s.digest(tx, authority, cut)?;
    let domain = if s.writing { READY } else { FENCED };
    let public = auth::key(&ledger.live(at).get(&peer).context("inactive peer")?.did)?;
    ensure!(
        public.verify(&[domain, digest.as_slice()].concat(), &bytes[40..]),
        "handoff signature or board state mismatch"
    );
    s.finish(tx)?;
    if s.writing {
        let receipt = sign(device, FENCED, cut, &authority, &digest)?;
        let changed = tx.execute(
            "INSERT INTO board_fences SELECT id,?3,?4 FROM subjects WHERE circle=?1 AND name=?2",
            params![s.circle, s.name, s.id, receipt],
        )?;
        ensure!(changed == 1, "missing writer");
        Ok(json!({"receipt":receipt}))
    } else {
        let changed=tx.execute(
            "INSERT INTO board_predecessors SELECT id,?3,?4,?5 FROM subjects WHERE circle=?1 AND name=?2",
            params![s.circle,s.name,s.source,s.id,req.value],
        )?;
        ensure!(changed == 1, "missing replacement");
        Ok(json!({"journal":&s.id[..32], "writer":s.mirror}))
    }
}

pub(in crate::astral) fn authority_digest(ledger: &Ledger) -> [u8; 32] {
    Authority::current(ledger).digest()
}
