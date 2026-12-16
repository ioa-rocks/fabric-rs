//! Every stage resolves the exact local session again. A drop or authority
//! change while a stream is in flight invalidates its next operation.
use super::{Feed, Journal, Ledger, PeerId, SECOND, Session};
use anyhow::{Result, ensure};
use fabric_replica::{Checkpoint, Page};

impl Journal {
    pub(in crate::astral) fn pending_mirrors(&self) -> Result<Vec<(String, PeerId)>> {
        let sql = format!("{} WHERE writing=1", Session::SELECT);
        let mut query = self.db.prepare(&sql)?;
        let mut pending = Vec::new();
        for row in query.query_map([], Session::from_row)? {
            let s = row?;
            let status = s.feed(&self.db, false)?.status(&self.db)?;
            if status.confirmed != Some(status.local) {
                pending.push((s.id, s.mirror.parse()?));
            }
        }
        Ok(pending)
    }

    fn session(&self, id: &str) -> Result<Session> {
        let sql = format!("{} WHERE session=?1", Session::SELECT);
        Ok(self.db.query_row(&sql, [id], Session::from_row)?)
    }

    pub(in crate::astral) fn mirror_failed(&self, id: &str, reason: &str) -> Result<()> {
        self.session(id)?
            .feed(&self.db, false)?
            .report_failure(&self.db, reason)
    }

    fn endpoint(
        &self,
        ledger: &Ledger,
        now: i64,
        id: &str,
        peer: PeerId,
        writing: bool,
    ) -> Result<(Session, Feed)> {
        let s = self.session(id)?;
        ensure!(s.writing == writing, "unexpected mirror role");
        s.authorize(
            ledger,
            self.device.public().to_peer_id(),
            peer,
            (now / SECOND) as u64,
        )?;
        let feed = s.feed(&self.db, false)?;
        Ok((s, feed))
    }

    pub(in crate::astral) fn mirror_checkpoint(
        &self,
        ledger: &Ledger,
        now: i64,
        id: &str,
        peer: PeerId,
        writing: bool,
    ) -> Result<Checkpoint> {
        let (_, feed) = self.endpoint(ledger, now, id, peer, writing)?;
        Ok(feed.status(&self.db)?.local)
    }

    pub(in crate::astral) fn mirror_page(
        &self,
        ledger: &Ledger,
        now: i64,
        id: &str,
        peer: PeerId,
        after: Checkpoint,
    ) -> Result<Page> {
        let (_, feed) = self.endpoint(ledger, now, id, peer, true)?;
        feed.page(&self.db, &peer.to_string(), after)
    }

    pub(in crate::astral) fn apply_mirror(
        &mut self,
        ledger: &Ledger,
        now: i64,
        id: &str,
        peer: PeerId,
        page: Page,
    ) -> Result<Checkpoint> {
        let (s, feed) = self.endpoint(ledger, now, id, peer, false)?;
        let result: Result<Checkpoint> = (|| {
            let tx = self.db.transaction()?;
            feed.apply_in(&tx, &peer.to_string(), &page, |revision, body| {
                s.project(&tx, revision, body, now / SECOND)
            })?;
            let used: i64 = tx.query_row(
                "SELECT used FROM mirror_sessions WHERE session=?1",
                [id],
                |r| r.get(0),
            )?;
            ensure!(used <= s.budget, "mirror projection budget exhausted");
            let point = feed.compact(&tx)?;
            tx.commit()?;
            Ok(point)
        })();
        if let Err(ref e) = result {
            feed.report_failure(&self.db, &e.to_string())?;
        }
        result
    }

    pub(in crate::astral) fn confirm_mirror(
        &mut self,
        ledger: &Ledger,
        now: i64,
        id: &str,
        peer: PeerId,
        receipt: (Page, Checkpoint),
    ) -> Result<()> {
        let (_, feed) = self.endpoint(ledger, now, id, peer, true)?;
        let tx = self.db.transaction()?;
        feed.confirm(&tx, &peer.to_string(), &receipt.0, receipt.1)?;
        feed.compact(&tx)?;
        tx.commit()?;
        Ok(())
    }
}
