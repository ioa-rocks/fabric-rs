//! Choose sources from the live roster. Location claims merely change
//! the order. A local scope change or placement downgrade stops a fill.
use super::Session;
use crate::{
    auth,
    vault::{object::Object, peer::Target},
};
use anyhow::{Result, ensure};
use libp2p::PeerId;
use rusqlite::params;
use std::collections::{BTreeSet, HashSet};

impl Session<'_> {
    pub fn check_download(&self, target: &Target) -> Result<()> {
        let bucket = self.bucket(&target.bucket)?;
        ensure!(bucket.id == target.bucket, "unexpected bucket");
        ensure!(
            !target.background || bucket.mode == "full",
            "placement changed"
        );
        self.allow(&bucket.id, "blob")?;
        let referenced: bool = self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM head_refs r JOIN objects o
               ON o.bucket=r.bucket AND o.id=r.object
             WHERE r.bucket=?1 AND r.hash=?2 AND o.deleted=0)",
            params![bucket.id, target.hash],
            |row| row.get(0),
        )?;
        ensure!(referenced, "no longer a live head");
        Ok(())
    }

    pub fn sources(&self, target: &Target, connected: HashSet<PeerId>) -> Result<Vec<PeerId>> {
        self.check_download(target)?;
        let mut q = self
            .db
            .prepare("SELECT node FROM locations WHERE bucket=?1 AND hash=?2 AND form='whole'")?;
        let hints = q
            .query_map(params![target.bucket, target.hash], |r| {
                r.get::<_, String>(0)
            })?
            .collect::<Result<HashSet<_>, _>>()?;
        let mut peers: Vec<_> = connected
            .into_iter()
            .filter(|&p| self.peer_may(p, &target.bucket, "blob").is_ok())
            .collect();
        peers.sort_by_key(|p| (!hints.contains(&p.to_string()), *p));
        Ok(peers)
    }

    pub fn missing(&self) -> Result<Vec<Target>> {
        let mut wanted = vec![];
        for b in self.catalog(None)? {
            if b.mode != "full" || self.allow(&b.id, "blob").is_err() {
                continue;
            }
            let mut seen = BTreeSet::new();
            let mut q = self
                .db
                .prepare("SELECT body FROM objects WHERE bucket=?1 AND deleted=0 ORDER BY id")?;
            let mut rows = q.query([&b.id])?;
            while let Some(row) = rows.next()? {
                let obj: Object = auth::decode(&row.get::<_, Vec<u8>>(0)?)?;
                for rev in obj.heads {
                    if !rev.deleted
                        && !rev.blob.is_empty()
                        && seen.insert(rev.blob.clone())
                        && !self.roots.has(&rev.blob)
                    {
                        wanted.push(Target::new(b.id.clone(), &rev, true));
                    }
                }
            }
        }
        Ok(wanted)
    }
}
