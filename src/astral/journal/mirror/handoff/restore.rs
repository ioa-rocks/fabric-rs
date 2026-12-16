//! Materialize the passive projection inside the caller's transaction.
//! Preparation rolls back these rows. Promotion commits only after verification.
use super::super::{SECOND, changes::Change};
use super::Session;
use anyhow::{Result, bail, ensure};
use rusqlite::{Connection, params};

impl Session {
    pub(super) fn restore(&self, db: &Connection, at: u64) -> Result<()> {
        let (ready, last): (bool, i64) = db.query_row(
            "SELECT ready,posts FROM mirror_sessions WHERE session=?1",
            [&self.id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        ensure!(ready, "incomplete mirror snapshot");
        let selected: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM selections WHERE circle=?1 AND name=?2)",
            [&self.circle, &self.name],
            |r| r.get(0),
        )?;
        ensure!(!selected, "clear the selected host before promotion");
        let settings: Vec<u8> = db.query_row(
            "SELECT body FROM mirror_items WHERE name=?1 AND kind='settings' AND key=''",
            [&self.name],
            |r| r.get(0),
        )?;
        let Change::Settings {
            created,
            accepts,
            capacity,
            draining,
        } = crate::auth::decode(&settings)?
        else {
            bail!("missing settings")
        };
        let touched = i64::try_from(at)? * SECOND;
        db.execute(
            "INSERT INTO subjects(circle,name,delivery,accepts,created,touched,idle,capacity,spread,draining,last_seq)
             VALUES(?1,?2,'board',?3,?4,?5,0,?6,0,?7,?8)",
            params![self.circle,self.name,accepts,created,touched,capacity,draining,last],
        )?;
        let sub = db.last_insert_rowid();
        db.execute(
            "INSERT INTO boards(subject,journal) VALUES(?1,?2)",
            params![sub, &self.id[..32]],
        )?;
        db.execute(
            "DELETE FROM placements WHERE circle=?1 AND name=?2 AND host=?3",
            [&self.circle, &self.name, &self.source],
        )?;
        let mut stmt =
            db.prepare("SELECT body FROM mirror_items WHERE name=?1 AND kind!='settings'")?;
        let mut rows = stmt.query([&self.name])?;
        while let Some(row) = rows.next()? {
            match crate::auth::decode(&row.get::<_, Vec<u8>>(0)?)? {
                Change::Post(post) => {
                    db.execute(
                        "INSERT INTO events(subject,seq,id,body) VALUES(?1,?2,?3,?4)",
                        params![sub, post.seq, post.id, serde_json::to_string(&post)?],
                    )?;
                }
                Change::Cursor {
                    principal,
                    label,
                    seq,
                } => {
                    db.execute(
                        "INSERT INTO cursors VALUES(?1,?2,?3,?4)",
                        params![sub, principal, label, seq],
                    )?;
                }
                Change::Withdrawal {
                    grant,
                    parent,
                    expires,
                } => {
                    db.execute(
                        "INSERT INTO withdrawn_publishers VALUES(?1,?2,?3,?4)",
                        params![sub, grant, parent, expires],
                    )?;
                }
                _ => bail!("unexpected mirror row"),
            }
        }
        db.execute(
            "DELETE FROM expired WHERE circle=?1 AND name=?2",
            [&self.circle, &self.name],
        )?;
        Ok(())
    }
}
