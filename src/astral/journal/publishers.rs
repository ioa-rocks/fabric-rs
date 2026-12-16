//! The board host serializes withdrawals with appends. Only this journal
//! can accept these proofs, so withdrawal needs no circle-wide roster edit.
use super::Operation;
use crate::{
    astral::{delegation::Scope, error::Failure},
    authority::Chain,
    wire::MAX_HELLO,
};
use anyhow::{Context, Result, ensure};
use base64::{Engine, prelude::BASE64_STANDARD as B64};
use rusqlite::params;
use serde_json::{Value, json};

const MAX_WITHDRAWALS: i64 = 4096;

impl Operation<'_> {
    fn check_board(&self, scope: &Scope<'_>, op: &str) -> Result<()> {
        ensure!(
            scope.permits(op, &self.req.name),
            Failure::Denied("outside board grant")
        );
        scope
            .check(&self.actor.chain, self.ledger, &self.actor.did, self.at())
            .context(Failure::Denied("inactive board grant"))?;
        let matches: bool = self.tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM boards WHERE subject=?1 AND journal=?2)",
            params![self.sub, scope.journal],
            |row| row.get(0),
        )?;
        ensure!(matches, Failure::Denied("different board journal"));
        Ok(())
    }

    pub(super) fn allow_append(&self, board: bool) -> Result<()> {
        let Some(scope) = Scope::parse(&self.actor.chain) else {
            return self.allow("publish");
        };
        ensure!(board, Failure::Denied("expected a board"));
        self.check_board(&scope, "append")?;
        let withdrawn: bool = self.tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM withdrawn_publishers WHERE grant_id=?1)",
            [self.actor.chain.leaf().id],
            |row| row.get(0),
        )?;
        ensure!(!withdrawn, Failure::Denied("withdrawn publisher"));
        Ok(())
    }

    pub(super) fn withdraw_publisher(&self) -> Result<Value> {
        let manager =
            Scope::parse(&self.actor.chain).context(Failure::Denied("manager required"))?;
        self.check_board(&manager, "board-withdraw")?;
        let raw = B64.decode(&self.req.value)?;
        ensure!(raw.len() <= MAX_HELLO, "oversized grant");
        let proof = Chain::verify_with(&raw, &self.ledger.root, &self.ledger.keys)
            .context(Failure::Denied("invalid publisher grant"))?;
        let parent = self.actor.chain.leaf().id;
        ensure!(
            Scope::parse(&proof).is_some_and(|s| !s.manager) && proof.links[0].id == parent,
            Failure::Denied("different parent grant")
        );
        let id = proof.leaf().id;
        // Repeated withdrawals are idempotent. A manager can only consume
        // its own allowance, and a provider can always revoke the parent.
        let exists: bool = self.tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM withdrawn_publishers WHERE grant_id=?1)",
            [id],
            |row| row.get(0),
        )?;
        if !exists && proof.expires > self.at() {
            let count: i64 = self.tx.query_row(
                "SELECT count(*) FROM withdrawn_publishers WHERE parent=?1",
                [parent],
                |row| row.get(0),
            )?;
            ensure!(
                count < MAX_WITHDRAWALS,
                Failure::Conflict("withdrawal limit reached, retire manager grant")
            );
            self.tx.execute(
                "INSERT INTO withdrawn_publishers(subject,grant_id,parent,expires) VALUES(?1,?2,?3,?4)",
                params![self.sub, id, parent, i64::try_from(proof.expires)?])?;
            self.mirror_withdrawal(id, parent, i64::try_from(proof.expires)?)?;
        }
        Ok(json!({"ok":true}))
    }
}
