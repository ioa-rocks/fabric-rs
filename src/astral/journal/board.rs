//! A board shares the append transaction with queues. Its posts never
//! enter the lease protocol. Each reader owns a separate durable position.
use super::Operation;
use crate::astral::{error::Failure, model::Event, peer::wire};
use anyhow::{Result, ensure};
use fabric_client::{BoardPage, BoardPost};
use rusqlite::{OptionalExtension, params};
use serde_json::Value;

// The enclosing Answer, journal ID, array header and position have fixed
// upper bounds. Measure each post in the encoding actually sent to peers.
const PAGE_BYTES: usize = wire::MAX - 1024;
const MAX_CURSORS: i64 = 64;

impl Operation<'_> {
    /// Return None only for a retry by the same principal with the same payload.
    pub(super) fn post_body(&self, event: Event, seq: i64) -> Result<Option<String>> {
        let previous: Option<String> = self
            .tx
            .query_row(
                "SELECT body FROM events WHERE subject=?1 AND id=?2",
                params![self.sub, event.id],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(raw) = previous {
            let prior: BoardPost = serde_json::from_str(&raw)?;
            ensure!(
                prior.author == self.actor.did
                    && prior.kind == event.kind
                    && prior.content == event.content
                    && prior.payload_ref == event.payload_ref
                    && prior.correlation_id == event.correlation_id
                    && prior.reply_target == event.reply_target,
                Failure::Conflict("board post ID already used")
            );
            return Ok(None);
        }
        let post = BoardPost {
            seq,
            author: self.actor.did.clone(),
            id: event.id,
            kind: event.kind,
            source: event.source,
            content: event.content,
            payload_ref: event.payload_ref,
            correlation_id: event.correlation_id,
            reply_target: event.reply_target,
            at: event.at,
        };
        ensure!(
            wire::encode(&post)?.len() <= PAGE_BYTES,
            "board post exceeds page budget"
        );
        Ok(Some(serde_json::to_string(&post)?))
    }

    pub(super) fn board(&self, op: &str) -> Result<Value> {
        self.allow("read")?;
        let r = self.req;
        let (journal, last): (String, i64) = self.tx.query_row(
            "SELECT journal,last_seq FROM boards JOIN subjects ON subjects.id=boards.subject
             WHERE subject=?1",
            [self.sub],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        ensure!(
            r.journal.is_empty() || r.journal == journal,
            Failure::Conflict("board journal changed")
        );
        ensure!(r.after <= last, Failure::Conflict("cursor beyond journal"));
        let saved: Option<i64> = self
            .tx
            .query_row(
                "SELECT seq FROM cursors WHERE subject=?1 AND principal=?2 AND label=?3",
                params![self.sub, self.actor.did, r.cursor],
                |row| row.get(0),
            )
            .optional()?;
        let mut page = BoardPage {
            journal,
            after: saved.unwrap_or(0).max(r.after),
            posts: vec![],
        };
        if op == "board-commit" {
            if saved.is_none() {
                let count: i64 = self.tx.query_row(
                    "SELECT count(*) FROM cursors WHERE subject=?1 AND principal=?2",
                    params![self.sub, self.actor.did],
                    |row| row.get(0),
                )?;
                ensure!(
                    count < MAX_CURSORS,
                    Failure::Conflict("board reader cursor limit reached")
                );
            }
            self.tx.execute(
                "INSERT INTO cursors VALUES(?1,?2,?3,?4) ON CONFLICT(subject,principal,label)
                 DO UPDATE SET seq=max(seq,excluded.seq)",
                params![self.sub, self.actor.did, r.cursor, page.after],
            )?;
            if saved != Some(page.after) {
                self.mirror_cursor(page.after)?;
            }
        } else {
            let mut query = self.tx.prepare(
                "SELECT body FROM events WHERE subject=?1 AND seq>?2 ORDER BY seq LIMIT ?3",
            )?;
            let mut rows = query.query(params![self.sub, page.after, r.n])?;
            let mut left = PAGE_BYTES;
            while let Some(row) = rows.next()? {
                let post: BoardPost = serde_json::from_str(&row.get::<_, String>(0)?)?;
                let size = wire::encode(&post)?.len();
                if size > left {
                    ensure!(!page.posts.is_empty(), "stored post exceeds page budget");
                    break;
                }
                left -= size;
                page.after = post.seq;
                page.posts.push(post);
            }
        }
        Ok(serde_json::to_value(page)?)
    }
}
