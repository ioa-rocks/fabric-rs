//! One deterministic view for a set of paths. A collision never edits the
//! underlying objects. Reserve real names before choosing conflict suffixes.
use super::{Object, Revision, conflict::conflict_name};
use crate::vault::check_name;
use anyhow::Result;
use std::collections::{BTreeMap, BTreeSet};

pub(in crate::vault) struct Entry<'a> {
    pub object: &'a Object,
    pub revision: &'a Revision,
    pub conflict: bool,
}

pub(in crate::vault) type Tree<'a> = BTreeMap<String, Entry<'a>>;

pub(in crate::vault) fn render(objects: &[Object]) -> Result<Tree<'_>> {
    let mut reserved = BTreeSet::new();
    let mut parents = BTreeSet::new();
    let mut ordered = Vec::new();
    for obj in objects {
        if obj.head()?.deleted {
            continue;
        }
        let name = &obj.name.v;
        check_name(name)?;
        for (end, _) in name.match_indices('/') {
            parents.insert(&name[..end]);
        }
        reserved.insert(name.as_str());
        ordered.push(obj);
    }
    reserved.extend(parents.iter().copied());
    ordered.sort_by_key(|o| (o.created_at, &o.created_by, &o.id));
    let mut tree = Tree::new();
    let mut seen = BTreeSet::new();
    for obj in ordered {
        let name = obj.name.v.as_str();
        for (index, r) in obj.heads.iter().rev().enumerate() {
            if r.deleted {
                continue;
            }
            // Identical primary files at one path have a single visible
            // copy. The object catalog still records both IDs and tags.
            if index == 0 && !seen.insert((name, &r.kind, &r.blob, &r.target)) {
                continue;
            }
            let conflict =
                index > 0 || tree.contains_key(name) || (parents.contains(name) && r.kind != "dir");
            let path = if conflict {
                let base = conflict_name(name, r.ts, &r.by)?;
                let mut path = base.clone();
                let mut i = 1;
                while reserved.contains(path.as_str()) || tree.contains_key(&path) {
                    i += 1;
                    path = format!("{base}-{i}");
                }
                check_name(&path)?;
                path
            } else {
                name.to_owned()
            };
            tree.insert(
                path,
                Entry {
                    object: obj,
                    revision: r,
                    conflict,
                },
            );
        }
    }
    Ok(tree)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn file(name: &str, content: &str, ts: i64) -> Object {
        Object::new(
            name.into(),
            Revision {
                kind: "file".into(),
                blob: content.into(),
                ..Default::default()
            },
            "alice",
            ts,
        )
        .unwrap()
    }

    #[test]
    fn real_paths_survive_conflict_suffixes_and_duplicate_writers() -> Result<()> {
        let mut objects = vec![
            file("doc.txt", "older", 1),
            file("doc.txt", "newer", 2),
            file("doc.txt", "newer", 3),
            file("doc.conflict-19700101-000000-alice.txt", "literal", 4),
            file("nested", "file", 5),
            file("nested/kid", "child", 6),
        ];
        let names = |objects: &[Object]| -> Result<BTreeMap<String, String>> {
            Ok(render(objects)?
                .into_iter()
                .map(|(p, e)| (p, e.revision.blob.clone()))
                .collect())
        };
        let first = names(&objects)?;
        assert_eq!(first.len(), 5);
        assert_eq!(first["doc.txt"], "older");
        assert_eq!(first["doc.conflict-19700101-000000-alice.txt"], "literal");
        assert_eq!(first["doc.conflict-19700101-000000-alice.txt-2"], "newer");
        assert!(!first.contains_key("nested"));
        objects.reverse();
        assert_eq!(names(&objects)?, first);
        Ok(())
    }
}
