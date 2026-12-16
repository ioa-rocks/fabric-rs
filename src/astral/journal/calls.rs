//! The request owns its reply. Closing it, removing the lease and
//! acknowledging the event always share the same SQLite transaction.
use super::Operation;
use crate::astral::error::Failure;
use crate::astral::{model::Event, signing::check_claim};
use anyhow::{Context, Result, ensure};
use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};

impl Operation<'_> {
    pub(super) fn open_call(&self, id: &str) -> Result<()> {
        let count: u32 = self.tx.query_row(
            "SELECT count(*) FROM calls c JOIN subjects s ON s.id=c.subject
             WHERE s.circle=?1 AND c.caller=?2",
            [&self.req.circle, &self.actor.did],
            |r| r.get(0),
        )?;
        ensure!(count < 100, Failure::Quota);
        self.tx.execute(
            "INSERT INTO calls(subject,id,caller,touched) VALUES(?1,?2,?3,?4)",
            params![self.sub, id, self.actor.did, self.now],
        )?;
        Ok(())
    }

    pub(super) fn finish(&self, op: &str) -> Result<Value> {
        self.prune()?;
        let r = self.req;
        let (acked, held, delivered): (Option<String>, Option<Vec<u8>>, bool) = self
            .tx
            .query_row(
                "SELECT e.acked_by,CASE WHEN l.principal=?3 THEN l.proof END,c.result IS NOT NULL
             FROM events e LEFT JOIN leases l USING(subject,id) LEFT JOIN calls c USING(subject,id)
             WHERE e.subject=?1 AND e.id=?2",
                params![self.sub, r.event_id, self.actor.did],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?
            .context(Failure::Missing("unknown event"))?;
        // Keep the original lease proof with the answer. The worker
        // may have renewed its credential between claim and completion.
        let owns = held.is_some();
        let complete = op == "complete";
        let same = acked.as_ref() == Some(&self.actor.did);
        if complete {
            self.allow("claim")?;
        } else if owns || same {
            self.allow("claim").or_else(|_| self.allow("ack"))?;
        } else {
            self.allow("ack")?;
        }
        if let Some(by) = acked {
            ensure!(
                !complete || by == self.actor.did,
                Failure::Denied("permission denied to complete")
            );
            return Ok(json!({"ok":true,"delivered":delivered}));
        }
        let mut result = None;
        if complete {
            ensure!(owns, Failure::Denied("only the live claimant may complete"));
            let mut ev = r.event.clone();
            if ev.correlation_id.is_empty() {
                ev.correlation_id = r.event_id.clone();
            }
            ev.prepare(&self.actor.label, self.now)?;
            if !self.remote && r.principal.is_none() && ev.signature.is_empty() {
                ev.sign_reply(self.device, &self.actor.did, &r.circle, &r.name)?;
            }
            ev.verify_reply(&r.circle, &r.name, &r.event_id, &self.actor.did)?;
            result = Some(serde_json::to_string(&ev)?);
        }
        let updated = self.tx.execute(
            "UPDATE calls SET closed=1,result=?3,proof=?4,touched=?5 WHERE subject=?1 AND id=?2",
            params![self.sub, r.event_id, result, held, self.now],
        )?;
        self.tx.execute(
            "UPDATE events SET acked_by=?3 WHERE subject=?1 AND id=?2",
            params![self.sub, r.event_id, self.actor.did],
        )?;
        self.tx.execute(
            "DELETE FROM leases WHERE subject=?1 AND id=?2",
            params![self.sub, r.event_id],
        )?;
        Ok(json!({"ok":true,"delivered":complete && updated==1}))
    }

    pub(super) fn collect(&self, op: &str) -> Result<Value> {
        self.allow("publish")?;
        let r = self.req;
        let entry = self
            .tx
            .query_row(
                "SELECT caller,closed,result,proof FROM calls WHERE subject=?1 AND id=?2",
                params![self.sub, r.event_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, bool>(1)?,
                        row.get::<_, Option<String>>(2)?,
                        row.get::<_, Option<Vec<u8>>>(3)?,
                    ))
                },
            )
            .optional()?;
        let Some((caller, closed, reply, proof)) = entry else {
            // Release is idempotent even when the call timed out.
            if !self.remote && op == "release" {
                return Ok(json!({"ok":true}));
            }
            anyhow::bail!(Failure::Missing("no reply is kept for this request"))
        };
        ensure!(
            caller == self.actor.did,
            Failure::Denied("reply belongs to another principal")
        );
        if op == "release" {
            self.tx.execute(
                "DELETE FROM calls WHERE subject=?1 AND id=?2",
                params![self.sub, r.event_id],
            )?;
            return Ok(json!({"ok":true}));
        }
        self.tx.execute(
            "UPDATE calls SET touched=?3 WHERE subject=?1 AND id=?2",
            params![self.sub, r.event_id, self.now],
        )?;
        let Some(raw) = reply else {
            ensure!(
                !closed,
                Failure::Gone("request was acknowledged without a reply")
            );
            return Ok(json!({}));
        };
        let ev: Event = serde_json::from_str(&raw)?;
        ev.verify_reply(&r.circle, &r.name, &r.event_id, &ev.signer)?;
        let proof = proof.context("missing reply proof")?;
        check_claim(self.ledger, &proof, &ev.signer, &r.name, self.at())
            .context(Failure::Unverified)?;
        if self.remote {
            return Ok(json!({"outcome":ev,"chain":proof}));
        }
        Ok(json!({"outcome":ev}))
    }
}
