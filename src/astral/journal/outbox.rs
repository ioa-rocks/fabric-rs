//! Durable one-way device publications. The network retry loop runs
//! between database jobs so an offline host cannot stall the writer.
use super::Journal;
use crate::astral::model::{Event, Request};
use anyhow::{Result, ensure};
use rusqlite::params;

impl Journal {
    pub(in crate::astral) fn park(&self, r: &Request) -> Result<bool> {
        ensure!(
            r.principal.is_none() && !r.reply,
            "only device casts may be queued"
        );
        let data = serde_json::to_string(&r.event)?;
        Ok(self.db.execute(
            "INSERT OR IGNORE INTO outbox(circle,name,id,event) VALUES(?1,?2,?3,?4)",
            params![r.circle, r.name, r.event.id, data],
        )? == 1)
    }

    pub(in crate::astral) fn pending(
        &self,
        circle: &str,
        after: i64,
    ) -> Result<Vec<(i64, Request)>> {
        let mut query = self.db.prepare(
            "SELECT rowid,name,event FROM outbox
             WHERE circle=?1 AND failure IS NULL AND rowid>?2 ORDER BY rowid LIMIT 32",
        )?;
        let mut rows = query.query(params![circle, after])?;
        let mut out = vec![];
        while let Some(row) = rows.next()? {
            let event: Event = serde_json::from_str(&row.get::<_, String>(2)?)?;
            out.push((
                row.get(0)?,
                Request {
                    circle: circle.to_owned(),
                    name: row.get(1)?,
                    event,
                    ..Default::default()
                },
            ));
        }
        Ok(out)
    }

    pub(in crate::astral) fn settle(&self, r: &Request, failed: Option<String>) -> Result<()> {
        if let Some(reason) = failed {
            self.db.execute(
                "UPDATE outbox SET failure=?4 WHERE circle=?1 AND name=?2 AND id=?3",
                params![r.circle, r.name, r.event.id, reason],
            )?;
        } else {
            self.db.execute(
                "DELETE FROM outbox WHERE circle=?1 AND name=?2 AND id=?3",
                params![r.circle, r.name, r.event.id],
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use libp2p::identity::Keypair;
    use std::path::Path;

    #[test]
    fn outbox_pages_pass_unreachable_work_without_replaying_other_principals() -> Result<()> {
        let db = Journal::open(Path::new(":memory:"), Keypair::generate_ed25519())?;
        let mut r = Request {
            circle: "circle".into(),
            name: "subject:offline".into(),
            ..Default::default()
        };
        for index in 0..32 {
            r.event.id = index.to_string();
            assert!(db.park(&r)?);
        }
        r.name = "subject:online".into();
        assert!(db.park(&r)?);
        let first = db.pending("circle", 0)?;
        let next = db.pending("circle", first.last().unwrap().0)?;
        assert_eq!(next.len(), 1);
        assert_eq!(next[0].1.name, "subject:online");
        db.settle(&r, Some("full".into()))?;
        assert!(db.pending("circle", first.last().unwrap().0)?.is_empty());
        r.reply = true;
        assert!(db.park(&r).is_err());
        Ok(())
    }
}
