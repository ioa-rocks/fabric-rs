//! Use the same board actions as a local journal. Capture their logical
//! mutation and roll the transaction back before proposing it for a vote.
use super::{Actor, Ledger, Operation, Request, mirror::changes::Change};
use crate::astral::{dispatch::nanos, peer::wire};
use anyhow::{Result, ensure};
use libp2p::identity::Keypair;
use rusqlite::{Connection, Transaction, params};
use serde_json::Value;
use std::sync::Arc;

pub(in crate::astral) fn plan(
    db: &Connection,
    key: &Keypair,
    ledger: &Ledger,
    actor: Arc<Actor>,
    op: &str,
    r: &Request,
) -> Result<(Value, Option<Vec<u8>>)> {
    let now = nanos()?;
    actor.authorize(ledger, r, op, (now / super::SECOND) as u64)?;
    let mut action = Operation {
        tx: db.unchecked_transaction()?,
        capture: Some(Default::default()),
        ledger,
        device: key,
        actor,
        now,
        resource: r.resource(op),
        sub: 0,
        remote: true,
        req: r,
    };
    let result = action.execute(op)?;
    let change = action.capture.unwrap().into_inner();
    action.tx.rollback()?;
    Ok((result, change.as_ref().map(wire::encode).transpose()?))
}

pub(in crate::astral) fn project(tx: &Transaction<'_>, _: i64, bytes: &[u8]) -> Result<()> {
    match crate::auth::decode(bytes)? {
        Change::Post(post) => {
            ensure!(
                tx.execute(
                    "UPDATE subjects SET last_seq=?1 WHERE id=1 AND last_seq+1=?1",
                    [post.seq]
                )? == 1,
                "ordered post sequence mismatch"
            );
            tx.execute(
                "INSERT INTO events(subject,seq,id,body) VALUES(1,?1,?2,?3)",
                params![post.seq, post.id, serde_json::to_string(&post)?],
            )?;
        }
        Change::Cursor {
            principal,
            label,
            seq,
        } => {
            tx.execute(
                "INSERT INTO cursors VALUES(1,?1,?2,?3) ON CONFLICT(subject,principal,label)
                DO UPDATE SET seq=max(seq,excluded.seq)",
                params![principal, label, seq],
            )?;
        }
        Change::Withdrawal {
            grant,
            parent,
            expires,
        } => {
            tx.execute(
                "INSERT INTO withdrawn_publishers VALUES(1,?1,?2,?3)",
                params![grant, parent, expires],
            )?;
        }
        _ => anyhow::bail!("unexpected ordered mutation"),
    }
    Ok(())
}
