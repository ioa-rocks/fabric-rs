//! An editor saw the versions in the manifest. Advance those vectors,
//! then let the ordinary merge and deletion hold handle newer arrivals.
use super::{Folder, Manifest, Object, Revision, Session, Tracked, View, scan::Walk};
use crate::vault::object::tree;
use anyhow::{Result, ensure};
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn same(a: &Revision, b: &Revision) -> bool {
    a.kind == b.kind
        && a.blob == b.blob
        && a.target == b.target
        && (a.kind != "file" || (a.mode & 0o111 == b.mode & 0o111 && a.mtime == b.mtime))
}

// Two independent local writers share a device counter. If the CLI
// already advanced it while the directory was offline, a revision based
// on the old counter could be dominated immediately. Preserve the working
// edit as a separate object in this case.
fn local_advanced(old: &Object, current: &Object, device: &str) -> bool {
    let count = |o: &Object| {
        o.heads
            .iter()
            .filter_map(|r| r.vv.get(device).copied())
            .max()
            .unwrap_or(0)
    };
    count(current) > count(old)
}

impl Folder {
    pub fn import(&self, s: &Session<'_>, walk: Walk) -> Result<View> {
        let b = self.check(s)?;
        let Walk {
            previous,
            seen,
            changed,
            filter,
        } = walk;
        let live = s.live_objects(&b)?;
        let current = tree::render(&live)?;
        let by_id: BTreeMap<_, _> = live.iter().map(|o| (&o.id, o)).collect();
        let mut records = BTreeMap::new();
        let mut resolve = BTreeSet::new();
        let mut tracked = Manifest::new();
        for (name, old) in &previous {
            if filter.skip(name, &old.rev.kind) || filter.excluded.contains(name) {
                continue;
            }
            if seen.contains(name) {
                tracked.insert(name.clone(), old.clone());
            } else if old.secondary()? {
                resolve.insert(old.object.id.clone());
            } else if by_id.get(&old.object.id).is_some_and(|o| {
                o.name.v == old.object.name.v && !local_advanced(&old.object, o, &s.me.did)
            }) {
                let mut gone = old.object.clone();
                let rev = Revision {
                    deleted: true,
                    ..old.rev.clone()
                };
                gone.revise(rev, &s.me.did, s.now)?;
                records.insert(gone.id.clone(), gone);
            }
        }
        for (name, change) in changed {
            let rev = change.rev;
            if let Some(temp) = change.staged {
                self.blobs.publish(&temp, &rev.blob)?;
            }
            let old = previous.get(&name);
            let mut adopt = None;
            if let Some(entry) = current.get(&name)
                && (same(entry.revision, &rev)
                    || (old.is_none()
                        && entry.revision.kind == "file"
                        && entry.revision.blob == rev.blob))
            {
                adopt = Some(Tracked::from_entry(entry, change.stamp.clone()));
            }
            if let Some(entry) = adopt {
                tracked.insert(name, entry);
                continue;
            }
            let object = if let Some(old) = old
                && !old.secondary()?
                && by_id
                    .get(&old.object.id)
                    .is_some_and(|o| !local_advanced(&old.object, o, &s.me.did))
            {
                let mut obj = old.object.clone();
                obj.revise(rev, &s.me.did, s.now)?;
                obj
            } else {
                if let Some(old) = old
                    && old.secondary()?
                {
                    resolve.insert(old.object.id.clone());
                }
                Object::new(name.clone(), rev, &s.me.did, s.now)?
            };
            tracked.insert(
                name,
                Tracked {
                    rev: object.head()?.clone(),
                    object: object.clone(),
                    stamp: change.stamp,
                },
            );
            records.insert(object.id.clone(), object);
        }
        // Removing both copies is a deletion. Resolving a missing sibling
        // as well would supersede that deletion and bypass its hold.
        for id in resolve {
            if records.contains_key(&id) {
                continue;
            }
            if let Some(entry) = tracked
                .values()
                .find(|t| t.object.id == id && t.object.head().ok() == Some(&t.rev))
            {
                let mut obj = entry.object.clone();
                obj.revise(entry.rev.clone(), &s.me.did, s.now)?;
                records.insert(id, obj);
            }
        }
        ensure!(self.open().is_ok(), "folder unavailable after walk");
        s.apply(&b, records, "local")?;
        s.save_manifest(&self.id, &previous, &tracked)?;
        let mut q = s.db.prepare("SELECT object FROM held WHERE bucket=?1")?;
        let held = q
            .query_map([&b.id], |r| r.get(0))?
            .collect::<Result<_, _>>()?;
        Ok(View {
            tracked,
            filter,
            held,
            objects: s.live_objects(&b)?,
            roots: s.roots.clone(),
        })
    }
}
