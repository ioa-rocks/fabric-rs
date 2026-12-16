//! Object IDs survive renames and replacement. A local revision advances
//! every observed head. Tag removal only covers observed add identities.
mod conflict;
mod merge;
pub(super) mod tree;
use super::{check_name, nonce};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;

#[derive(Clone, Serialize, Deserialize, Debug, PartialEq, Eq)]
pub(super) struct Name {
    pub v: String,
    pub ts: i64,
    pub by: String,
}

type Counters = BTreeMap<String, u64>;
type Times = BTreeMap<String, i64>;

#[derive(Clone, Default, Serialize, Deserialize, Debug, PartialEq, Eq)]
pub(super) struct Tags {
    adds: BTreeMap<String, Times>,
    dels: Times,
}

fn random_id() -> Result<String> {
    Ok(nonce()?.iter().map(|b| format!("{b:02x}")).collect())
}

impl Tags {
    pub fn edit(&mut self, add: &[String], remove: &[String], now: i64) -> Result<()> {
        for tag in add {
            ensure!(!tag.is_empty() && !tag.contains(','), "invalid tag");
            self.adds
                .entry(tag.clone())
                .or_default()
                .insert(random_id()?, now);
        }
        for tag in remove {
            if let Some(ids) = self.adds.get(tag) {
                for id in ids.keys() {
                    self.dels.insert(id.clone(), now);
                }
            }
        }
        Ok(())
    }

    pub fn list(&self) -> Vec<&str> {
        self.adds
            .iter()
            .filter(|(_, ids)| ids.keys().any(|id| !self.dels.contains_key(id)))
            .map(|(tag, _)| tag.as_str())
            .collect()
    }
}

#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Eq, Debug)]
#[serde(default)]
pub(super) struct Revision {
    pub blob: String,
    pub size: u64,
    pub kind: String,
    pub mode: u32,
    pub mtime: i64,
    pub target: String,
    pub deleted: bool,
    pub confirmed: bool,
    pub ts: i64,
    pub by: String,
    pub vv: Counters,
}

#[derive(Clone, Serialize, Deserialize, Debug, PartialEq, Eq)]
pub(super) struct Object {
    pub id: String,
    pub created_at: i64,
    pub created_by: String,
    pub name: Name,
    pub heads: Vec<Revision>,
    pub tags: Tags,
}

impl Object {
    pub fn new(name: String, revision: Revision, by: &str, ts: i64) -> Result<Self> {
        check_name(&name)?;
        let mut obj = Self {
            id: random_id()?,
            created_at: ts,
            created_by: by.to_owned(),
            name: Name {
                v: name,
                by: by.to_owned(),
                ts,
            },
            heads: vec![],
            tags: Tags::default(),
        };
        obj.revise(revision, by, ts)?;
        Ok(obj)
    }

    pub fn head(&self) -> Result<&Revision> {
        self.heads.last().context("object without a revision")
    }

    pub fn revise(&mut self, mut next: Revision, by: &str, ts: i64) -> Result<()> {
        let mut vv = Counters::new();
        for head in &self.heads {
            for (device, n) in &head.vv {
                let seen = vv.entry(device.clone()).or_default();
                *seen = (*seen).max(*n);
            }
        }
        let own = vv.entry(by.to_owned()).or_default();
        *own = own.checked_add(1).context("revision counter exhausted")?;
        next.vv = vv;
        next.ts = ts;
        next.by = by.to_owned();
        self.heads = vec![next];
        Ok(())
    }

    pub fn info(&self) -> Result<Value> {
        let h = self.head()?;
        Ok(
            json!({"id":self.id,"name":self.name.v,"created_at":self.created_at,
            "modified_at":h.ts,"tags":self.tags.list(),"blob":h.blob,"size":h.size,
            "kind":h.kind,"mode":h.mode,"mtime":h.mtime,"target":h.target,"deleted":h.deleted,"conflicts":self.conflicts()?}),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_revision_advances_every_observed_head() -> Result<()> {
        let mut obj = Object::new("photo".into(), Revision::default(), "a", 1)?;
        obj.heads.push(Revision {
            vv: Counters::from([("b".into(), 3)]),
            ..Default::default()
        });
        obj.revise(Revision::default(), "a", 2)?;
        assert_eq!(obj.heads.len(), 1);
        assert_eq!(
            obj.head()?.vv,
            Counters::from([("a".into(), 2), ("b".into(), 3)])
        );
        Ok(())
    }

    #[test]
    fn removed_tag_can_be_added_again() -> Result<()> {
        let mut tags = Tags::default();
        let tag = ["photo".into()];
        tags.edit(&tag, &[], 1)?;
        tags.edit(&[], &tag, 2)?;
        assert!(tags.list().is_empty());
        tags.edit(&tag, &[], 3)?;
        assert_eq!(tags.list(), ["photo"]);
        Ok(())
    }
}
