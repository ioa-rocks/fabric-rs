//! Count deletions over a ten-minute window, including after restart.
//! Held records stay out of the advertised heads until the user decides.
use super::{Bucket, Session};
use crate::{
    auth,
    vault::{bucket::Policy, encode, object::Object},
};
use anyhow::{Result, ensure};
use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};
use std::collections::BTreeMap;

const WINDOW: i64 = 600_000_000_000;

impl Policy {
    fn hold(&self, count: i64, live: i64) -> bool {
        let min = if self.hold_min_count == 0 {
            20
        } else {
            self.hold_min_count
        };
        let percent = if self.hold_min_percent == 0 {
            5
        } else {
            self.hold_min_percent
        };
        min > 0 && count >= min && count.saturating_mul(100) >= live.saturating_mul(percent)
    }
}

struct Change {
    old: Option<Object>,
    merged: Object,
    deleting: bool,
    parked: bool,
}

impl Session<'_> {
    fn pending(&self, b: &Bucket, incoming: Object) -> Result<Option<Change>> {
        let saved = self
            .db
            .query_row(
                "SELECT body FROM objects WHERE bucket=?1 AND id=?2",
                params![b.id, incoming.id],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()?;
        let Some(saved) = saved else {
            return Ok(Some(Change {
                old: None,
                merged: incoming,
                deleting: false,
                parked: false,
            }));
        };
        let old: Object = auth::decode(&saved)?;
        if old == incoming {
            return Ok(None);
        }
        let merged = old.clone().merge(incoming)?;
        if old == merged {
            return Ok(None);
        }
        let head = merged.head()?;
        let deleting = !old.head()?.deleted && head.deleted && !head.confirmed;
        let parked = self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM held WHERE bucket=?1 AND object=?2)",
            params![b.id, old.id],
            |row| row.get(0),
        )?;
        Ok(Some(Change {
            old: Some(old),
            merged,
            deleting,
            parked,
        }))
    }

    fn should_hold(&self, b: &Bucket, incoming: i64) -> Result<bool> {
        self.db.execute(
            "DELETE FROM recent_deletes WHERE seen < ?1",
            [self.now.saturating_sub(WINDOW)],
        )?;
        let (live, recent, held): (i64, i64, i64) = self.db.query_row(
            "SELECT (SELECT count(*) FROM objects WHERE bucket=?1 AND deleted=0),
                    (SELECT count(*) FROM recent_deletes WHERE bucket=?1),
                    (SELECT count(*) FROM held WHERE bucket=?1)",
            [&b.id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        Ok(b.policy.hold(recent + held + incoming, live))
    }

    pub(super) fn apply(
        &self,
        b: &Bucket,
        records: BTreeMap<String, Object>,
        from: &str,
    ) -> Result<()> {
        let mut changes = vec![];
        let mut deleting = 0;
        for record in records.into_values() {
            if let Some(change) = self.pending(b, record)? {
                if change.deleting && !change.parked {
                    deleting += 1;
                }
                changes.push(change);
            }
        }
        let hold = deleting > 0 && self.should_hold(b, deleting)?;
        for Change {
            old,
            merged,
            deleting,
            parked,
        } in changes
        {
            if deleting && (hold || parked) {
                self.db.execute(
                    "INSERT INTO held(bucket,object,body,sender,seen) VALUES(?1,?2,?3,?4,?5)
                     ON CONFLICT(bucket,object) DO UPDATE SET body=excluded.body,sender=excluded.sender
                     WHERE held.body<>excluded.body",
                    params![b.id, merged.id, encode(&merged)?, from, self.now],
                )?;
                continue;
            }
            if deleting {
                self.db.execute(
                    "INSERT INTO recent_deletes VALUES(?1,?2)",
                    params![b.id, self.now],
                )?;
            }
            if parked && merged.head()?.confirmed {
                self.db.execute(
                    "DELETE FROM held WHERE bucket=?1 AND object=?2",
                    params![b.id, merged.id],
                )?;
            }
            if let Some(before) = old {
                self.record_versions(b, &before, &merged)?;
            }
            self.save(b, &merged)?;
        }
        Ok(())
    }

    pub fn held(&self, b: &Bucket) -> Result<Value> {
        let mut query = self.db.prepare(
            "SELECT object,name,sender,seen FROM held h JOIN objects o
             ON h.bucket=o.bucket AND h.object=o.id WHERE h.bucket=?1 ORDER BY seen,name,object",
        )?;
        let mut rows = query.query([&b.id])?;
        let mut held = vec![];
        while let Some(r) = rows.next()? {
            held.push(
                json!({"id":r.get::<_,String>(0)?, "name":r.get::<_,String>(1)?,
                             "from":r.get::<_,String>(2)?, "first_seen":r.get::<_,i64>(3)?}),
            );
        }
        Ok(Value::Array(held))
    }

    pub fn decide(&self, b: &Bucket, decision: &str) -> Result<Value> {
        self.writable(b)?;
        ensure!(
            matches!(decision, "accept" | "reject"),
            "expected accept or reject"
        );
        let mut query = self.db.prepare(
            "SELECT o.body,h.body FROM held h JOIN objects o ON h.bucket=o.bucket AND h.object=o.id
             WHERE h.bucket=?1",
        )?;
        let mut records = vec![];
        let mut rows = query.query([&b.id])?;
        while let Some(row) = rows.next()? {
            let current: Object = auth::decode(&row.get::<_, Vec<u8>>(0)?)?;
            let parked: Object = auth::decode(&row.get::<_, Vec<u8>>(1)?)?;
            records.push((current, parked));
        }
        for (current, parked) in &records {
            let mut merged = current.clone().merge(parked.clone())?;
            // An unseen concurrent edit must survive even when accepting.
            if merged.head()?.deleted {
                let mut next = if decision == "reject" {
                    current.head()?.clone()
                } else {
                    merged.head()?.clone()
                };
                next.deleted = decision == "accept";
                next.confirmed = next.deleted;
                merged.revise(next, &self.me.did, self.now)?;
            }
            self.record_versions(b, current, &merged)?;
            self.save(b, &merged)?;
        }
        self.db
            .execute("DELETE FROM held WHERE bucket=?1", [&b.id])?;
        Ok(json!({"count":records.len()}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn default_threshold_requires_both_twenty_and_five_percent() {
        let mut p = Policy::default();
        assert!(!p.hold(19, 20));
        assert!(p.hold(20, 400));
        assert!(!p.hold(20, 401));
        p.hold_min_count = -1;
        assert!(!p.hold(500, 500));
    }
}
