//! Snapshot and incremental writes use the same logical records. The end
//! marker separates the initial snapshot from subsequent board activity.
use super::{Feed, Operation, Session};
use crate::astral::peer::wire;
use anyhow::{Result, ensure};
use fabric_client::BoardPost;
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
pub(in crate::astral::journal) enum Change {
    Settings {
        created: i64,
        accepts: String,
        capacity: i64,
        draining: bool,
    },
    Post(BoardPost),
    Cursor {
        principal: String,
        label: String,
        seq: i64,
    },
    Withdrawal {
        grant: [u8; 32],
        parent: [u8; 32],
        expires: i64,
    },
    Ready {
        last_seq: i64,
    },
}

impl Change {
    fn settings(db: &Connection, name: &str, circle: &str) -> Result<Self> {
        Ok(db.query_row(
            "SELECT created,accepts,capacity,draining FROM subjects WHERE name=?1 AND circle=?2",
            [name, circle],
            |r| {
                Ok(Self::Settings {
                    created: r.get(0)?,
                    accepts: r.get(1)?,
                    capacity: r.get(2)?,
                    draining: r.get(3)?,
                })
            },
        )?)
    }

    fn record(self, tx: &Connection, feed: Feed) -> Result<()> {
        feed.record(tx, &wire::encode(&self)?)?;
        Ok(())
    }
}

impl Operation<'_> {
    fn capture(&self, change: impl FnOnce() -> Result<Change>) -> Result<()> {
        if let Some(slot) = &self.capture {
            ensure!(
                slot.replace(Some(change()?)).is_none(),
                "multiple ordered mutations"
            );
            return Ok(());
        }
        if let Some(s) = Session::find(&self.tx, &self.req.name)? {
            ensure!(
                s.writing
                    && s.circle == self.req.circle
                    && s.source == self.device.public().to_peer_id().to_string(),
                "drop the passive mirror before hosting this subject"
            );
            change()?.record(&self.tx, s.feed(&self.tx, false)?)?;
        }
        Ok(())
    }

    pub(in crate::astral::journal) fn mirror_settings(&self, op: &str) -> Result<()> {
        self.capture(|| {
            ensure!(
                op != "remove" && self.req.idle_s == 0,
                "drop the mirror before removal or idle expiry"
            );
            Change::settings(&self.tx, &self.req.name, &self.req.circle)
        })
    }

    pub(in crate::astral::journal) fn mirror_post(&self, body: &str) -> Result<()> {
        self.capture(|| Ok(Change::Post(serde_json::from_str(body)?)))
    }

    pub(in crate::astral::journal) fn mirror_cursor(&self, seq: i64) -> Result<()> {
        self.capture(|| {
            Ok(Change::Cursor {
                principal: self.actor.did.clone(),
                label: self.req.cursor.clone(),
                seq,
            })
        })
    }

    pub(in crate::astral::journal) fn mirror_withdrawal(
        &self,
        grant: [u8; 32],
        parent: [u8; 32],
        expires: i64,
    ) -> Result<()> {
        self.capture(|| {
            Ok(Change::Withdrawal {
                grant,
                parent,
                expires,
            })
        })
    }
}

impl Session {
    pub(super) fn snapshot(&self, tx: &Connection, feed: Feed, at: u64) -> Result<()> {
        self.visit(tx, at, |change| change.record(tx, feed))
    }

    pub(super) fn visit(
        &self,
        tx: &Connection,
        at: u64,
        mut emit: impl FnMut(Change) -> Result<()>,
    ) -> Result<()> {
        let (sub, last_seq): (i64, i64) = tx.query_row(
            "SELECT id,last_seq FROM subjects WHERE name=?1 AND circle=?2",
            [&self.name, &self.circle],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        emit(Change::settings(tx, &self.name, &self.circle)?)?;
        let mut posts = tx.prepare("SELECT body FROM events WHERE subject=?1 ORDER BY seq")?;
        let mut rows = posts.query([sub])?;
        let mut count = 0;
        while let Some(row) = rows.next()? {
            let post: BoardPost = serde_json::from_str(&row.get::<_, String>(0)?)?;
            count += 1;
            ensure!(post.seq == count, "inconsistent board sequence");
            emit(Change::Post(post))?;
        }
        ensure!(count == last_seq, "incomplete board history");
        let mut cursors = tx.prepare(
            "SELECT principal,label,seq FROM cursors WHERE subject=?1 ORDER BY principal,label",
        )?;
        let mut rows = cursors.query([sub])?;
        while let Some(r) = rows.next()? {
            emit(Change::Cursor {
                principal: r.get(0)?,
                label: r.get(1)?,
                seq: r.get(2)?,
            })?;
        }
        let mut grants = tx.prepare("SELECT grant_id,parent,expires FROM withdrawn_publishers WHERE subject=?1 AND expires>?2 ORDER BY grant_id")?;
        let mut rows = grants.query(params![sub, i64::try_from(at)?])?;
        while let Some(r) = rows.next()? {
            emit(Change::Withdrawal {
                grant: r.get(0)?,
                parent: r.get(1)?,
                expires: r.get(2)?,
            })?;
        }
        emit(Change::Ready { last_seq })
    }

    pub(super) fn project(
        &self,
        tx: &Connection,
        revision: i64,
        body: &[u8],
        now: i64,
    ) -> Result<()> {
        let change: Change = crate::auth::decode(body)?;
        ensure!(
            revision != 1 || matches!(change, Change::Settings { .. }),
            "missing board settings"
        );
        let (kind, key, expiry) = match change {
            Change::Settings { .. } => ("settings", String::new(), None),
            Change::Post(post) => {
                ensure!(
                    tx.execute(
                        "UPDATE mirror_sessions SET posts=?2 WHERE name=?1 AND posts+1=?2",
                        params![self.name, post.seq]
                    )? == 1,
                    "bad post sequence"
                );
                ("post", post.seq.to_string(), None)
            }
            Change::Cursor {
                principal,
                label,
                seq,
            } => {
                let last: i64 = tx.query_row(
                    "SELECT posts FROM mirror_sessions WHERE name=?1",
                    [&self.name],
                    |r| r.get(0),
                )?;
                ensure!((0..=last).contains(&seq), "invalid reader position");
                ("cursor", serde_json::to_string(&(principal, label))?, None)
            }
            Change::Withdrawal { grant, expires, .. } => {
                if expires <= now {
                    return Ok(());
                }
                (
                    "withdrawal",
                    blake3::Hash::from(grant).to_string(),
                    Some(expires),
                )
            }
            Change::Ready { last_seq } => {
                ensure!(
                    tx.execute(
                        "UPDATE mirror_sessions SET ready=1 WHERE name=?1 AND posts=?2 AND ready=0",
                        params![self.name, last_seq]
                    )? == 1,
                    "invalid snapshot boundary"
                );
                return Ok(());
            }
        };
        tx.execute(
            "INSERT INTO mirror_items(name,kind,key,body,expires) VALUES(?1,?2,?3,?4,?5)
            ON CONFLICT(name,kind,key) DO UPDATE SET body=excluded.body,expires=excluded.expires",
            params![self.name, kind, key, body, expiry],
        )?;
        Ok(())
    }
}
