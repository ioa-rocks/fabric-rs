//! Replaced bytes are local history, separate from replicated heads.
//! Retention starts when this device observes the replacement.
use super::{Bucket, Session};
use crate::{
    auth,
    vault::{
        bucket::Policy,
        encode,
        object::{Object, Revision},
    },
};
use anyhow::{Context, Result, ensure};
use rusqlite::params;
use serde_json::{Value, json};

impl Policy {
    pub(super) fn trash_live(&self, deleted: i64, now: i64) -> bool {
        let days = match self.trash_days {
            ..0 => return true,
            0 => 30,
            n => n,
        };
        now.saturating_sub(deleted) <= days.saturating_mul(86_400_000_000_000)
    }

    pub(super) fn version_live(&self, replaced: i64, now: i64) -> bool {
        let days = match self.version_days {
            ..0 => return false,
            0 => return self.trash_live(replaced, now),
            n => n,
        };
        now.saturating_sub(replaced) <= days.saturating_mul(86_400_000_000_000)
    }
}

impl Session<'_> {
    pub(super) fn record_versions(&self, b: &Bucket, old: &Object, new: &Object) -> Result<()> {
        for h in &old.heads {
            if h.blob.is_empty() || new.heads.iter().any(|n| n.blob == h.blob) {
                continue;
            }
            self.db.execute(
                "INSERT OR IGNORE INTO versions VALUES(?1,?2,?3,?4,?5)",
                params![b.id, old.id, self.now, h.blob, encode(h)?],
            )?;
        }
        Ok(())
    }

    fn history(&self, b: &Bucket, id: &str) -> Result<Vec<(i64, Revision)>> {
        let mut q = self.db.prepare(
            "SELECT replaced,revision FROM versions
            WHERE bucket=?1 AND object=?2 ORDER BY replaced DESC,hash",
        )?;
        let mut rows = q.query([&b.id, id])?;
        let mut versions = vec![];
        while let Some(row) = rows.next()? {
            let at = row.get(0)?;
            if b.policy.version_live(at, self.now) {
                versions.push((at, auth::decode(&row.get::<_, Vec<u8>>(1)?)?));
            }
        }
        Ok(versions)
    }

    pub fn versions(&self, b: &Bucket, reference: &str) -> Result<Value> {
        let obj = self.object(b, reference, false)?;
        let history = self.history(b, &obj.id)?;
        Ok(Value::Array(
            history
                .into_iter()
                .map(|(at, r)| {
                    json!({"blob":r.blob,"size":r.size,"written":r.ts,"by":r.by,
                   "replaced":at,"held":self.roots.has(&r.blob)})
                })
                .collect(),
        ))
    }

    pub(super) fn earlier(&self, b: &Bucket, id: &str, prefix: &str) -> Result<Revision> {
        ensure!(
            prefix.len() >= 8,
            "use at least eight characters of the hash"
        );
        let mut matches = self
            .history(b, id)?
            .into_iter()
            .map(|(_, rev)| rev)
            .filter(|r| r.blob.starts_with(prefix));
        let chosen = matches.next().context("unknown version")?;
        ensure!(matches.all(|r| r.blob == chosen.blob), "ambiguous version");
        ensure!(self.roots.has(&chosen.blob), "version content unavailable");
        Ok(chosen)
    }
}

#[cfg(test)]
mod tests {
    use super::Policy;

    #[test]
    fn versions_follow_trash_unless_overridden() {
        const DAY: i64 = 86_400_000_000_000;
        let mut policy = Policy::default();
        assert!(policy.version_live(0, 30 * DAY));
        assert!(!policy.version_live(0, 30 * DAY + 1));
        policy.trash_days = -1;
        assert!(policy.version_live(0, i64::MAX));
        policy.version_days = 2;
        assert!(!policy.version_live(0, 3 * DAY));
        assert!(policy.trash_live(0, i64::MAX));
        policy.version_days = -1;
        assert!(!policy.version_live(0, 0));
    }
}
