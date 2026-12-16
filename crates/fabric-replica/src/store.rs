use super::{Checkpoint, Feed, MAX_RECORDS, Page, frame::OVERHEAD};
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OptionalExtension, params};

pub(super) struct State {
    pub writing: bool,
    pub peer: String,
    pub used: i64,
    pub budget: i64,
    pub confirmed: i64,
    pub error: Option<String>,
}

impl Feed {
    pub(super) fn state(self, db: &Connection) -> Result<State> {
        Ok(db.query_row(
            "SELECT writing, CASE WHEN writing THEN mirror ELSE source END,
                    used, budget, confirmed, last_error FROM replica_feeds WHERE id=?1",
            [self.0],
            |row| {
                Ok(State {
                    writing: row.get(0)?,
                    peer: row.get(1)?,
                    used: row.get(2)?,
                    budget: row.get(3)?,
                    confirmed: row.get(4)?,
                    error: row.get(5)?,
                })
            },
        )?)
    }

    pub(super) fn error(self, db: &Connection, message: Option<&str>) -> Result<()> {
        db.execute(
            "UPDATE replica_feeds SET last_error=substr(?2,1,256)
             WHERE id=?1 AND last_error IS NOT ?2",
            params![self.0, message],
        )?;
        Ok(())
    }

    pub(super) fn track<T>(self, db: &Connection, op: impl FnOnce() -> Result<T>) -> Result<T> {
        let result = op();
        if let Err(e) = &result {
            let _ = self.error(db, Some(&e.to_string()));
        }
        result
    }

    pub(super) fn at(self, db: &Connection, revision: i64) -> Result<Checkpoint> {
        let base = self.base(db)?;
        ensure!(revision >= base.revision, "revision compacted");
        if revision == base.revision {
            return Ok(base);
        }
        let digest = db
            .query_row(
                "SELECT digest FROM replica_changes WHERE feed=?1 AND revision=?2",
                params![self.0, revision],
                |row| row.get(0),
            )
            .optional()?
            .context("missing revision")?;
        Ok(Checkpoint { revision, digest })
    }

    pub(super) fn head(self, db: &Connection) -> Result<Checkpoint> {
        let revision: Option<i64> = db.query_row(
            "SELECT max(revision) FROM replica_changes WHERE feed=?1",
            [self.0],
            |row| row.get(0),
        )?;
        match revision {
            Some(n) => self.at(db, n),
            None => self.base(db),
        }
    }

    pub(super) fn verify(self, db: &Connection, point: Checkpoint) -> Result<()> {
        ensure!(
            self.at(db, point.revision)? == point,
            "different scope or divergent history"
        );
        Ok(())
    }

    pub(super) fn insert(self, tx: &Connection, point: Checkpoint, payload: &[u8]) -> Result<()> {
        let changed = tx.execute(
            "UPDATE replica_feeds SET used=used+?2 WHERE id=?1 AND budget-used>=?2",
            params![self.0, i64::try_from(payload.len() + OVERHEAD)?],
        )?;
        ensure!(changed == 1, "replica budget exhausted");
        tx.execute(
            "INSERT INTO replica_changes VALUES(?1,?2,?3,?4)",
            params![self.0, point.revision, point.digest, payload],
        )?;
        Ok(())
    }

    pub(super) fn range(self, db: &Connection, after: Checkpoint) -> Result<Page> {
        let mut page = Page::new(after);
        let mut stmt = db.prepare(
            "SELECT revision,digest,payload FROM replica_changes WHERE feed=?1 AND revision>?2
             ORDER BY revision LIMIT ?3",
        )?;
        let mut rows = stmt.query(params![self.0, after.revision, MAX_RECORDS as i64])?;
        while let Some(row) = rows.next()? {
            let point = Checkpoint {
                revision: row.get(0)?,
                digest: row.get(1)?,
            };
            if !page.push(row.get_ref(2)?.as_blob()?, point)? {
                break;
            }
        }
        Ok(page)
    }
}
