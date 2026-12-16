use super::{Journal, Ledger, PeerId, Session};
use crate::astral::model::Request;
use anyhow::{Context, Result, bail, ensure};
use rusqlite::{Connection, params};
use serde_json::{Value, json};

impl Journal {
    pub(in crate::astral::journal) fn mirror_control(
        &mut self,
        ledger: &Ledger,
        op: &str,
        req: &Request,
        at: u64,
    ) -> Result<Value> {
        let local = self.device.public().to_peer_id();
        let tx = self.db.transaction()?;
        let existing = Session::find(&tx, &req.name)?;
        let result = match op {
            "mirror-send" | "mirror-receive" => {
                ensure!(existing.is_none(), "already mirroring this subject");
                let writing = op == "mirror-send";
                let peer: PeerId = req.host.parse()?;
                ensure!(local != peer, "cannot mirror to self");
                ensure!(
                    (4096..=64 << 20).contains(&req.mirror_bytes),
                    "expected 4 KiB to 64 MiB"
                );
                let id = if writing {
                    tx.query_row(
                        "SELECT journal || '-' || lower(hex(randomblob(16)))
                        FROM subjects JOIN boards ON subjects.id=boards.subject
                        WHERE circle=?1 AND name=?2 AND idle=0",
                        [&req.circle, &req.name],
                        |row| row.get(0),
                    )
                    .context("expected a local board without idle expiry")?
                } else {
                    ensure!(
                        req.journal.len() == 65
                            && req.journal.as_bytes()[32] == b'-'
                            && req
                                .journal
                                .bytes()
                                .enumerate()
                                .all(|(i, b)| i == 32 || b.is_ascii_hexdigit()),
                        "invalid mirror session"
                    );
                    let hosted: bool = tx.query_row(
                        "SELECT EXISTS(SELECT 1 FROM subjects WHERE circle=?1 AND name=?2)",
                        [&req.circle, &req.name],
                        |row| row.get(0),
                    )?;
                    ensure!(!hosted, "already hosting this subject");
                    req.journal.clone()
                };
                let (source, mirror) = if writing {
                    (local, peer)
                } else {
                    (peer, local)
                };
                let s = Session {
                    name: req.name.clone(),
                    circle: req.circle.clone(),
                    id,
                    source: source.to_string(),
                    mirror: mirror.to_string(),
                    writing,
                    budget: req.mirror_bytes.into(),
                };
                s.authorize(ledger, local, peer, at)?;
                tx.execute(
                    "INSERT INTO mirror_sessions(name,circle,session,source,mirror,writing,budget)
                     VALUES(?1,?2,?3,?4,?5,?6,?7)",
                    params![
                        s.name, s.circle, s.id, s.source, s.mirror, s.writing, s.budget
                    ],
                )?;
                let feed = s.feed(&tx, true)?;
                if writing {
                    s.snapshot(&tx, feed, at)?;
                }
                s.status(&tx)?
            }
            "mirror-prepare" | "mirror-fence" | "mirror-promote" => {
                super::handoff::run(&tx, &self.device, ledger, op, req, at)?
            }
            "mirror-drop" | "mirror-status" => {
                let s = existing.context("no mirror configured")?;
                ensure!(s.circle == req.circle, "wrong circle");
                if op == "mirror-status" {
                    s.status(&tx)?
                } else {
                    ensure!(s.id == req.journal, "mirror session changed");
                    s.feed(&tx, false)?.forget(&tx)?;
                    tx.execute("DELETE FROM mirror_sessions WHERE session=?1", [s.id])?;
                    json!({"ok":true})
                }
            }
            _ => bail!("unknown mirror operation"),
        };
        tx.commit()?;
        Ok(result)
    }
}

impl Session {
    fn status(&self, db: &Connection) -> Result<Value> {
        let feed = self.feed(db, false)?;
        let status = feed.status(db)?;
        let mut result = json!({
            "name": self.name,
            "session": self.id,
            "source": self.source,
            "mirror": self.mirror,
            "role": if self.writing { "writer" } else { "passive" },
            "budget": self.budget,
            "local": status.local.revision,
            "compacted": feed.base(db)?.revision,
            "last_error": status.last_error
        });
        if let Some(point) = status.confirmed {
            result["confirmed"] = json!(point.revision);
            result["pending_bytes"] = json!(status.used);
        } else {
            let (ready, posts, used): (bool, i64, i64) = db.query_row(
                "SELECT ready,posts,used FROM mirror_sessions WHERE session=?1",
                [&self.id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?;
            result["snapshot_complete"] = json!(ready);
            result["posts"] = json!(posts);
            result["used"] = json!(used);
            for kind in ["cursor", "withdrawal"] {
                let count: i64 = db.query_row(
                    "SELECT count(*) FROM mirror_items WHERE name=?1 AND kind=?2",
                    [&self.name, kind],
                    |r| r.get(0),
                )?;
                result[format!("{kind}s")] = json!(count);
            }
        }
        Ok(result)
    }
}
