//! Single-circle membership under an Ed25519 trust anchor. Preserve signed
//! bytes, derive the winning admission from all facts, and only then judge it.
mod retention;

use anyhow::{Context, Result, bail, ensure};
use libp2p::PeerId;
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;
use std::collections::{BTreeMap, HashMap};

use crate::{
    auth::{self, Id, Member},
    authority::{
        Chain,
        history::{History, Retired},
        revocation::{Cut, Revoker},
    },
};

/// The same resource owner and operation must be used on both sides
/// of a cross-circle grant, even when the identity has a different root.
#[derive(Clone, Copy)]
pub(crate) struct Operation<'a> {
    pub owner: &'a str,
    pub kind: &'a str,
    pub name: &'a str,
    pub verb: &'a str,
    pub now: u64,
}

impl Operation<'_> {
    fn allowed_by(self, chain: &Chain) -> bool {
        chain.allows(self.owner, self.kind, self.name, self.verb)
    }
}

#[derive(Default, Serialize, Deserialize)]
pub(crate) struct CircleSet {
    pub did: String,
    #[serde(default)]
    pub a: Vec<ByteBuf>,
    #[serde(default)]
    pub r: Vec<ByteBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub h: Vec<ByteBuf>,
}

#[derive(Clone)]
pub(crate) struct Ledger {
    pub root: String,
    /// Device-local circle label. Excluded from the signed record set.
    pub name: String,
    pub(crate) keys: History,
    admissions: BTreeMap<Id, (Member, ByteBuf)>,
    revocations: BTreeMap<Id, (Revoker, ByteBuf)>,
}

impl Ledger {
    pub fn new(root: String) -> Self {
        Self {
            root,
            name: String::new(),
            keys: History::default(),
            admissions: BTreeMap::new(),
            revocations: BTreeMap::new(),
        }
    }

    pub fn signer(&self) -> &str {
        self.keys.current(&self.root)
    }

    pub fn admission(&self, raw: &[u8]) -> Result<Member> {
        auth::admission_with(raw, &self.root, &self.keys)
    }

    pub fn advance(&mut self, tip: &ByteBuf) -> Result<bool> {
        if !self.keys.learn(&self.root, tip)? {
            return Ok(false);
        }
        // Rejudge both sides before picking winners. A compromised
        // key's removal can be the only thing hiding a valid admission.
        self.admissions
            .retain(|_, (_, raw)| auth::admission_with(raw, &self.root, &self.keys).is_ok());
        self.revocations
            .retain(|_, (_, raw)| Revoker::verify(raw, &self.root, &self.keys).is_ok());
        Ok(true)
    }

    pub fn admit(&mut self, member: Member, raw: ByteBuf) -> bool {
        self.admissions.insert(member.id, (member, raw)).is_none()
    }

    pub fn revoke(&mut self, raw: ByteBuf) -> Result<bool> {
        let (id, cut) = Revoker::verify(&raw, &self.root, &self.keys)?;
        Ok(self.revocations.insert(id, (cut, raw)).is_none())
    }

    // A restoration can arrive before the removal it acknowledges. Keep
    // even losing statements so the result converges in every delivery order.
    fn eligible(&self, m: &Member) -> bool {
        self.revocations.iter().all(|(id, (cut, _))| {
            !cut.root_removal(m.peer) || m.chain.leaf().acks.binary_search(id).is_ok()
        })
    }

    pub fn raw(&self, id: &Id) -> Result<&[u8]> {
        let (_, bytes) = self
            .admissions
            .get(id)
            .context("missing signed admission")?;
        Ok(bytes)
    }

    pub fn history(&self) -> impl Iterator<Item = &Member> {
        self.admissions.values().map(|(member, _)| member)
    }

    pub fn known(&self, peer: PeerId) -> bool {
        self.history().any(|m| m.peer == peer)
            || self.revocations.values().any(|(cut, _)| {
                cut.ancestor.is_none()
                    && matches!(cut.cut,Cut::Removal(p)|Cut::Sweep(p,_) if p==peer)
            })
    }

    // An expired admission may be renewed. A missing acknowledgement
    // requires an explicit restore, even if another fact has a later date.
    pub fn renewal(&self, peer: PeerId, restore: bool) -> Result<(&[u8], Vec<ByteBuf>)> {
        let candidates = || self.history().filter(|m| m.peer == peer);
        let order = |m: &&Member| (m.issued, m.expires, m.id);
        let eligible = candidates().filter(|m| self.eligible(m)).max_by_key(order);
        let Some(prev) = eligible.or_else(|| candidates().max_by_key(order)) else {
            bail!("unknown device")
        };
        ensure!(
            restore == eligible.is_none(),
            "use restore for a removed device and renew otherwise"
        );
        ensure!(
            !self.revoked(&prev.chain, restore),
            "admission or issuer revoked"
        );
        Ok((self.raw(&prev.id)?, self.acknowledgements(peer)?))
    }

    pub fn acknowledgements(&self, peer: PeerId) -> Result<Vec<ByteBuf>> {
        let mut ids = std::collections::BTreeSet::new();
        for m in self.history().filter(|m| m.peer == peer) {
            ids.extend(m.chain.leaf().acks.iter().copied());
        }
        for (id, (cut, _)) in &self.revocations {
            if cut.root_removal(peer) {
                ids.insert(*id);
            }
        }
        ensure!(ids.len() <= 64, "removal acknowledgement limit reached");
        Ok(ids
            .into_iter()
            .map(|id| ByteBuf::from(id.to_vec()))
            .collect())
    }

    // Restoration may acknowledge missing root removals on the leaf.
    // It never bypasses a cut on a parent or a specific statement.
    fn revoked(&self, chain: &Chain, restoring: bool) -> bool {
        !chain.honoured(&self.keys)
            || chain.links.iter().enumerate().any(|(i, link)| {
                self.revocations.iter().any(|(id, (issuer, _))| {
                    if restoring && i + 1 == chain.links.len() && issuer.root_removal(link.peer) {
                        return false;
                    }
                    issuer.targets(id, link, &chain.links[..i])
                })
            })
    }

    fn valid(&self, m: &Member, now: u64) -> bool {
        m.chain.current(now) && !self.revoked(&m.chain, false)
    }

    pub fn accepts(&self, m: &Member, now: u64) -> bool {
        self.valid(m, now)
    }

    fn latest_by_peer<'a>(
        members: impl Iterator<Item = &'a Member>,
    ) -> HashMap<PeerId, &'a Member> {
        let mut winners = HashMap::new();
        for m in members {
            let slot = winners.entry(m.peer).or_insert(m);
            if (m.issued, m.expires, m.id) > (slot.issued, slot.expires, slot.id) {
                *slot = m;
            }
        }
        winners
    }

    fn winners(&self) -> HashMap<PeerId, &Member> {
        Self::latest_by_peer(self.history().filter(|m| self.eligible(m)))
    }

    /// Match the same terms as renewal. Only fall back to withdrawn
    /// terms when the device has no eligible admission left to renew.
    pub fn device_targets(&self) -> impl Iterator<Item = &Member> {
        let mut targets = Self::latest_by_peer(self.history());
        targets.extend(self.winners());
        targets.into_values()
    }

    pub fn live(&self, now: u64) -> HashMap<PeerId, &Member> {
        let mut winners = self.winners();
        // A by-ID cut or expiry on the winner never promotes a superseded fact.
        winners.retain(|_, m| self.valid(m, now));
        winners
    }

    // Re-check the current roster on every operation. An older sub-key
    // cannot retain a verb its issuer lost on a more recent admission.
    pub fn authorize(
        &self,
        chain: &Chain,
        presenter: &str,
        kind: &str,
        name: &str,
        verb: &str,
        now: u64,
    ) -> Result<()> {
        self.check_chain(
            chain,
            presenter,
            Operation {
                owner: &self.root,
                kind,
                name,
                verb,
                now,
            },
        )
    }

    /// Bind a grant to the recipient circle's live admission of the
    /// authenticated device. Never use the grant alone as its identity.
    pub fn authorize_shared(
        &self,
        grant: &Chain,
        recipient: &Ledger,
        presenter: PeerId,
        op: Operation<'_>,
    ) -> Result<()> {
        ensure!(
            op.owner == self.root && recipient.root != self.root,
            "wrong resource owner or recipient"
        );
        self.check_chain(grant, &recipient.root, op)?;
        let live = recipient.live(op.now);
        let member = live.get(&presenter).context("inactive recipient device")?;
        recipient.check_chain(&member.chain, &member.did, op)
    }

    /// Offline only. The signed audience anchors an unheld circle's
    /// proof. The caller must use authorize_shared for any held circle.
    pub fn authorize_foreign(
        &self,
        grant: &Chain,
        proof: &[u8],
        presenter: &str,
        op: Operation<'_>,
    ) -> Result<()> {
        let anchor = &grant.leaf().terms.aud;
        ensure!(
            op.owner == self.root && *anchor != self.root,
            "wrong resource owner or recipient"
        );
        self.check_chain(grant, anchor, op)?;
        let identity = Chain::verify(proof, anchor)?;
        ensure!(
            identity.leaf().terms.aud == presenter,
            "wrong presenting device"
        );
        ensure!(
            identity.current(op.now),
            "identity expired or not yet valid"
        );
        ensure!(op.allowed_by(&identity), "operation outside identity scope");
        Ok(())
    }

    fn check_chain(&self, chain: &Chain, presenter: &str, op: Operation<'_>) -> Result<()> {
        let leaf = &chain.leaf().terms;
        ensure!(
            leaf.sub == self.root && leaf.aud == presenter,
            "wrong circle or presenter"
        );
        ensure!(chain.current(op.now), "proof expired or not yet valid");
        ensure!(op.allowed_by(chain), "operation outside signed scope");
        ensure!(!self.revoked(chain, false), "authority revoked");
        let winners = self.winners();
        for link in &chain.links {
            if let Some(entry) = winners.get(&link.peer) {
                ensure!(
                    self.valid(entry, op.now) && op.allowed_by(&entry.chain),
                    "current admission no longer permits operation"
                );
            }
        }
        Ok(())
    }

    pub fn invalidated(&self, chain: &Chain) -> bool {
        self.revoked(chain, false)
    }

    // On withdrawal send only cuts against this device or a link
    // in its proof. Do not send the roster or other devices' cuts.
    pub(super) fn withdrawal(&self, peer: PeerId) -> Vec<ByteBuf> {
        self.revocations
            .iter()
            .filter(|(id, (issuer, _))| {
                self.history().filter(|m| m.peer == peer).any(|member| {
                    let links = &member.chain.links;
                    links
                        .iter()
                        .enumerate()
                        .any(|(i, link)| issuer.targets(id, link, &links[..i]))
                })
            })
            .map(|(_, (_, raw))| raw.clone())
            .collect()
    }

    fn cuts(&self) -> Vec<ByteBuf> {
        self.revocations
            .values()
            .map(|(_, raw)| raw.clone())
            .collect()
    }

    pub fn hello(&self, local: PeerId, now: u64) -> Result<Vec<u8>> {
        let live = self.live(now);
        let Some(own) = live.get(&local) else {
            bail!("local admission expired or revoked")
        };
        auth::hello(
            self.raw(&own.id)?.to_vec(),
            self.cuts(),
            self.keys.records(),
        )
    }

    pub fn export(&self) -> CircleSet {
        CircleSet {
            did: self.root.clone(),
            a: self
                .admissions
                .values()
                .map(|(_, raw)| raw.clone())
                .collect(),
            r: self.cuts(),
            h: self.keys.records(),
        }
    }

    pub fn load(&mut self, set: CircleSet) -> Result<()> {
        ensure!(set.did == self.root, "unsupported circle or key history");
        for tip in &set.h {
            self.advance(tip)?;
        }
        for r in set.r {
            if let Err(e) = self.revoke(r)
                && !e.is::<Retired>()
            {
                return Err(e);
            }
        }
        for raw in set.a {
            match self.admission(&raw) {
                Ok(m) => {
                    self.admit(m, raw);
                }
                Err(e) if e.is::<Retired>() => (),
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member(peer: PeerId, serial: u8) -> Member {
        Member {
            fingerprint: String::new(),
            did: String::new(),
            peer,
            issued: serial.into(),
            starts: 1,
            expires: 100,
            tun: None,
            id: [serial; 32],
            chain: Chain::fixture(peer, [serial; 32], serial.into(), 100),
            name: String::new(),
        }
    }

    #[test]
    fn missing_admission_is_an_error() {
        let ledger = Ledger::new("test".into());
        assert!(ledger.raw(&[0; 32]).is_err());
    }

    #[test]
    fn unseen_removal_can_change_the_winner_in_any_order() {
        let p = PeerId::random();
        for order in [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ] {
            let mut l = Ledger::new(String::new());
            for event in order {
                match event {
                    0 => {
                        l.revocations.insert(
                            [5; 32],
                            (
                                Revoker {
                                    cut: Cut::Removal(p),
                                    ancestor: None,
                                },
                                ByteBuf::new(),
                            ),
                        );
                    }
                    1 => {
                        let mut m = member(p, 3);
                        m.chain.links[0].acks.push([5; 32]);
                        l.admit(m, ByteBuf::new());
                    }
                    _ => {
                        l.admit(member(p, 4), ByteBuf::new());
                    }
                }
            }
            assert_eq!(l.live(10)[&p].issued, 3);
            l.revocations.insert(
                [6; 32],
                (
                    Revoker {
                        cut: Cut::Removal(p),
                        ancestor: None,
                    },
                    ByteBuf::new(),
                ),
            );
            assert!(l.live(10).is_empty());
        }
    }

    #[test]
    fn no_fallback_on_expiry_or_by_id_revocation() {
        let p = PeerId::random();
        let mut l = Ledger::new(String::new());
        l.admit(member(p, 1), ByteBuf::new());
        let mut winner = member(p, 2);
        winner.expires = 25;
        winner.chain.expires = 25;
        l.admit(winner, ByteBuf::new());
        assert_eq!(l.live(24)[&p].issued, 2);
        assert!(l.live(25).is_empty());
        l.revocations.insert(
            [3; 32],
            (
                Revoker {
                    cut: Cut::Statement([2; 32]),
                    ancestor: None,
                },
                ByteBuf::new(),
            ),
        );
        assert!(l.live(20).is_empty());
    }

    #[test]
    fn expiry_does_not_restore_a_loser_or_discard_unresolved_cuts() {
        use crate::authority::MAX_WINDOW;
        let peer = PeerId::random();
        let mut ledger = Ledger::new(String::new());
        let mut latest = member(peer, 2);
        latest.expires = 25;
        latest.chain = Chain::fixture(peer, latest.id, 2, 25);
        ledger.admit(latest, ByteBuf::new());
        ledger.admit(member(peer, 1), ByteBuf::new());
        assert_eq!(ledger.lapsed(25).next().unwrap().issued, 2);
        assert!(ledger.live(25).is_empty());
        for (serial, cut) in [
            (3, Cut::Statement([2; 32])),
            (4, Cut::Statement([99; 32])),
            (5, Cut::Sweep(PeerId::random(), 25)),
            (6, Cut::Removal(PeerId::random())),
        ] {
            ledger.revocations.insert(
                [serial; 32],
                (
                    Revoker {
                        cut,
                        ancestor: None,
                    },
                    ByteBuf::new(),
                ),
            );
        }
        assert!(ledger.lapsed(25).next().is_none());
        assert!(!ledger.prune(MAX_WINDOW + 24));
        assert!(ledger.prune(MAX_WINDOW + 25));
        assert_eq!(ledger.history().count(), 1);
        assert!(ledger.live(MAX_WINDOW + 25).is_empty());
        assert!(ledger.prune(MAX_WINDOW + 100));
        assert!(!ledger.known(peer));
        assert_eq!(ledger.revocations.len(), 2);
        assert!(ledger.revocations.contains_key(&[4; 32]));
        assert!(ledger.revocations.contains_key(&[6; 32]));
        assert!(!ledger.prune(u64::MAX));
    }
}
