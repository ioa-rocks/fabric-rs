//! ADR 0019. Losing admissions can still win after a late removal or
//! handover. Drop one only when even an older winner must have expired.
use super::{Cut, Ledger, Member};
use crate::authority::MAX_WINDOW;
use std::collections::HashMap;

impl Ledger {
    pub fn lapsed(&self, now: u64) -> impl Iterator<Item = &Member> {
        self.winners()
            .into_values()
            .filter(move |m| m.expires <= now && !self.revoked(&m.chain, false))
    }

    pub fn prune(&mut self, now: u64) -> bool {
        let Some(cutoff) = now.checked_sub(MAX_WINDOW) else {
            return false;
        };
        // Collect link expiries before forgetting their proofs. If we
        // have never seen a target, there is no safe age for its cut.
        let before = self.admissions.len() + self.revocations.len();
        if !self.revocations.is_empty() {
            let expiry: HashMap<_, _> = self
                .history()
                .flat_map(|member| &member.chain.links)
                .map(|link| (link.id, link.terms.exp))
                .collect();
            self.revocations.retain(|_, (issuer, _)| match issuer.cut {
                Cut::Removal(_) => true,
                Cut::Sweep(_, through) => through > cutoff,
                Cut::Statement(id) => expiry.get(&id).is_none_or(|exp| *exp > cutoff),
            });
        }
        // A delegated leaf could be issued after its parent expired.
        // Preserve the bound on issue time even for that dead chain.
        self.admissions
            .retain(|_, (member, _)| member.expires.max(member.issued) > cutoff);
        before != self.admissions.len() + self.revocations.len()
    }
}
