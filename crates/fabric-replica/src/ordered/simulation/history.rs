//! Independent oracle. This protocol sends Accept only after the local
//! vote commits. A remote Accepted therefore establishes a chosen value,
//! even if its reply is lost and neither side projects it before restart.
use super::{Operation, WITHDRAW};
use crate::Checkpoint;
use anyhow::{Result, ensure};
use rusqlite::Connection;

#[derive(Default)]
pub(super) struct History {
    chosen: Vec<u8>,
    points: Vec<Checkpoint>,
}

impl History {
    pub fn minimum(&self) -> usize {
        self.chosen.len()
    }

    pub fn accepted(&mut self, base: Checkpoint, value: &[u8]) -> Result<()> {
        let slot = usize::try_from(base.revision)?;
        ensure!(
            slot <= self.chosen.len() && value.len() == 1,
            "vote beyond chosen prefix"
        );
        if self.points.is_empty() {
            self.points.push(base);
        }
        ensure!(
            self.points[slot] == base,
            "accepted against a divergent prefix"
        );
        let id = value[0];
        if slot < self.chosen.len() {
            ensure!(
                self.chosen[slot] == id,
                "split at slot {}: {:?} vs {id}",
                slot + 1,
                self.chosen
            );
        } else {
            ensure!(!self.chosen.contains(&id), "duplicate {id}");
            ensure!(
                id.is_multiple_of(2) || !self.chosen.contains(&WITHDRAW),
                "post {id} after withdrawal"
            );
            self.chosen.push(id);
            self.points.push(base.next(value)?);
        }
        Ok(())
    }

    pub fn check(&self, db: &Connection) -> Result<Vec<u8>> {
        let items = read(db)?;
        ensure!(
            self.chosen.starts_with(&items),
            "uncommitted projection {items:?}, chosen {:?}",
            self.chosen
        );
        Ok(items)
    }

    pub fn finish(
        &self,
        db: &Connection,
        op: Operation,
        minimum: usize,
        point: Checkpoint,
    ) -> Result<()> {
        let items = self.check(db)?;
        ensure!(
            items.len() >= minimum,
            "stale success {items:?}, required {minimum} entries"
        );
        ensure!(
            point.revision as usize == items.len(),
            "projection behind checkpoint"
        );
        if !self.points.is_empty() {
            ensure!(
                point == self.points[items.len()],
                "incorrect checkpoint digest"
            );
        }
        if let Operation::Write(id) = op {
            ensure!(
                items.contains(&id) || (id % 2 == 1 && items.contains(&WITHDRAW)),
                "acknowledged missing write {id}"
            );
        }
        Ok(())
    }

    pub fn converged(&self, db: &Connection) -> Result<()> {
        ensure!(
            read(db)? == self.chosen,
            "incomplete recovery of {:?}",
            self.chosen
        );
        Ok(())
    }
}

pub(super) fn read(db: &Connection) -> Result<Vec<u8>> {
    let mut query = db.prepare("SELECT id FROM effects ORDER BY slot")?;
    Ok(query
        .query_map([], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?)
}
