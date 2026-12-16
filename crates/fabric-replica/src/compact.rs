//! The caller retains an application snapshot covering each discarded
//! prefix. Recovery below this boundary requires a fresh enrollment.
use super::{Checkpoint, Feed, frame::OVERHEAD};
use anyhow::{Result, ensure};
use rusqlite::{Connection, OptionalExtension, params};

impl Feed {
    pub fn base(self, db: &Connection) -> Result<Checkpoint> {
        Ok(db
            .query_row(
                "SELECT revision,digest FROM replica_bases WHERE feed=?1",
                [self.0],
                |r| {
                    Ok(Checkpoint {
                        revision: r.get(0)?,
                        digest: r.get(1)?,
                    })
                },
            )
            .optional()?
            .unwrap_or(Checkpoint {
                revision: 0,
                digest: self.0,
            }))
    }

    /// Retain a checkpoint through the last confirmed writer revision
    /// or the mirror's entire applied projection. Commit with that state.
    pub fn compact(self, tx: &Connection) -> Result<Checkpoint> {
        ensure!(!tx.is_autocommit(), "compact requires a transaction");
        let state = self.state(tx)?;
        let point = if state.writing {
            self.at(tx, state.confirmed)?
        } else {
            self.head(tx)?
        };
        if point == self.base(tx)? {
            return Ok(point);
        }
        let removed: i64 = tx.query_row(
            "SELECT coalesce(sum(length(payload)+?3),0) FROM replica_changes
             WHERE feed=?1 AND revision<=?2",
            params![self.0, point.revision, OVERHEAD as i64],
            |r| r.get(0),
        )?;
        tx.execute(
            "DELETE FROM replica_changes WHERE feed=?1 AND revision<=?2",
            params![self.0, point.revision],
        )?;
        tx.execute(
            "UPDATE replica_feeds SET used=used-?2 WHERE id=?1",
            params![self.0, removed],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO replica_bases VALUES(?1,?2,?3)",
            params![self.0, point.revision, point.digest],
        )?;
        Ok(point)
    }

    /// Local operator teardown. Does not delete application data.
    pub fn forget(self, tx: &Connection) -> Result<()> {
        ensure!(!tx.is_autocommit(), "forget requires a transaction");
        tx.execute("DELETE FROM replica_changes WHERE feed=?1", [self.0])?;
        tx.execute("DELETE FROM replica_bases WHERE feed=?1", [self.0])?;
        tx.execute("DELETE FROM replica_feeds WHERE id=?1", [self.0])?;
        Ok(())
    }
}
