//! A revision wins by observing a previous write. For concurrent
//! revisions we keep all heads and sort only to choose a display order.
use super::{Counters, Name, Object, Revision, Tags, Times};
use crate::vault::check_name;
use anyhow::{Result, ensure};
use std::cmp::Ordering;

const MAX_HEADS: usize = 128;

fn advance_times(current: &mut Times, incoming: Times) {
    for (id, ts) in incoming {
        current
            .entry(id)
            .and_modify(|v| *v = (*v).max(ts))
            .or_insert(ts);
    }
}

impl Tags {
    fn merge(&mut self, other: Tags) {
        for (tag, adds) in other.adds {
            advance_times(self.adds.entry(tag).or_default(), adds);
        }
        advance_times(&mut self.dels, other.dels);
    }
}

impl Name {
    fn order(&self) -> (i64, &str, &str) {
        (self.ts, &self.by, &self.v)
    }
}

// All counters are positive after normalization. Map inequality then
// supplies the strict part of the version-vector comparison.
fn dominates(a: &Counters, b: &Counters) -> bool {
    a != b && b.iter().all(|(key, n)| a.get(key).is_some_and(|m| m >= n))
}

impl Revision {
    fn validate(&mut self) -> Result<()> {
        self.vv.retain(|_, count| *count != 0);
        ensure!(
            !self.by.is_empty() && self.vv.len() <= 4096,
            "invalid revision author or vector"
        );
        ensure!(self.size <= i64::MAX as u64, "invalid object size");
        if self.kind.is_empty() {
            self.kind = "file".into();
        }
        match self.kind.as_str() {
            "file" => {
                let hash = blake3::Hash::from_hex(&self.blob)?;
                ensure!(
                    hash.to_hex().as_str() == self.blob && self.target.is_empty(),
                    "invalid file"
                );
            }
            "dir" => ensure!(
                self.blob.is_empty() && self.target.is_empty(),
                "invalid directory"
            ),
            "symlink" => ensure!(
                self.blob.is_empty() && !self.target.is_empty() && !self.target.contains('\0'),
                "invalid symlink"
            ),
            _ => anyhow::bail!("unsupported entry kind"),
        }
        Ok(())
    }

    fn compare(&self, other: &Self) -> Ordering {
        // Go orders by liveness, timestamp, author, blob and link target.
        // Include metadata to break ties deterministically across replicas.
        other
            .deleted
            .cmp(&self.deleted)
            .then_with(|| self.ts.cmp(&other.ts))
            .then_with(|| self.by.cmp(&other.by))
            .then_with(|| self.blob.cmp(&other.blob))
            .then_with(|| self.target.cmp(&other.target))
            .then_with(|| self.vv.cmp(&other.vv))
            .then_with(|| self.kind.cmp(&other.kind))
            .then_with(|| self.mode.cmp(&other.mode))
            .then_with(|| self.mtime.cmp(&other.mtime))
            .then_with(|| self.confirmed.cmp(&other.confirmed))
    }
}

fn frontier(mut heads: Vec<Revision>) -> Result<Vec<Revision>> {
    // Go can backfill a zero size later. Put the known size first.
    heads.sort_unstable_by(|a, b| a.compare(b).then_with(|| b.size.cmp(&a.size)));
    heads.dedup_by(|a, b| a.compare(b).is_eq() && (a.size == 0 || a.size == b.size));
    let mut keep = vec![];
    for head in &heads {
        if !heads.iter().any(|other| dominates(&other.vv, &head.vv)) {
            keep.push(head.clone());
        }
    }
    ensure!(
        !keep.is_empty() && keep.len() <= MAX_HEADS,
        "invalid concurrent head count"
    );
    Ok(keep)
}

impl Object {
    pub fn incoming(raw: &[u8]) -> Result<Self> {
        let mut obj: Self = crate::auth::decode(raw)?;
        ensure!(
            obj.id.len() == 32 && obj.id.bytes().all(|c| c.is_ascii_hexdigit()),
            "invalid object ID"
        );
        check_name(&obj.name.v)?;
        ensure!(
            !obj.created_by.is_empty() && !obj.name.by.is_empty(),
            "missing author"
        );
        ensure!(obj.heads.len() <= MAX_HEADS, "too many heads");
        for rev in &mut obj.heads {
            rev.validate()?;
        }
        obj.heads = frontier(obj.heads)?;
        Ok(obj)
    }

    pub fn merge(mut self, other: Self) -> Result<Self> {
        ensure!(self.id == other.id, "different object IDs");
        if (other.created_at, &other.created_by) < (self.created_at, &self.created_by) {
            self.created_at = other.created_at;
            self.created_by = other.created_by;
        }
        if other.name.order() > self.name.order() {
            self.name = other.name;
        }
        self.tags.merge(other.tags);
        self.heads.extend(other.heads);
        self.heads = frontier(self.heads)?;
        Ok(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::encode;

    fn file(body: &str) -> Revision {
        Revision {
            blob: blake3::hash(body.as_bytes()).to_hex().to_string(),
            kind: "file".into(),
            size: body.len() as u64,
            ..Default::default()
        }
    }

    #[test]
    fn concurrent_changes_converge_and_delete_loses_to_live_content() -> Result<()> {
        let mut base = Object::new("film".into(), file("v1"), "a", 1)?;
        let tag = ["draft".into()];
        base.tags.edit(&tag, &[], 1)?;
        let mut left = base.clone();
        left.tags.edit(&[], &tag, 2)?;
        left.name = Name {
            v: "left".into(),
            by: "a".into(),
            ts: 2,
        };
        left.revise(file("left"), "a", 2)?;
        let mut right = base.clone();
        right.tags.edit(&tag, &[], 2)?;
        right.name = Name {
            v: "right".into(),
            by: "b".into(),
            ts: 2,
        };
        right.revise(file("right"), "b", 2)?;
        let mut deleted = base.clone();
        let mut gone = file("v1");
        gone.deleted = true;
        deleted.revise(gone, "c", 3)?;
        let a = left.clone().merge(right.clone())?.merge(deleted.clone())?;
        let b = deleted.merge(right.merge(left)?)?.merge(base)?;
        assert_eq!(a, b);
        assert_eq!(a, b.clone().merge(b)?);
        assert_eq!(a.heads.len(), 3);
        assert_eq!(a.head()?.by, "b");
        assert_eq!(a.name.v, "right");
        assert_eq!(a.tags.list(), ["draft"]);
        let mut resolved = Object::incoming(&encode(&a)?)?;
        resolved.revise(file("resolved"), "b", 4)?;
        assert_eq!(resolved.clone().merge(a)?, resolved);
        Ok(())
    }

    #[test]
    fn valid_size_wins_and_invalid_records_are_rejected() -> Result<()> {
        let obj = Object::new("film".into(), file("bytes"), "a", 1)?;
        let mut other = obj.clone();
        other.heads[0].size = 0;
        assert_eq!(other.clone().merge(obj.clone())?, obj);
        other.heads[0].blob = "../bad".into();
        assert!(Object::incoming(&encode(&other)?).is_err());
        other.heads.clear();
        assert!(Object::incoming(&encode(&other)?).is_err());
        Ok(())
    }
}
