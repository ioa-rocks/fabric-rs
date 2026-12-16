//! All local object edits enter here, including offline CLI operations.
use super::{Bucket, Session};
use crate::{
    auth,
    vault::{
        check_name, encode,
        object::{Name, Object, Revision},
    },
};
use anyhow::{Context, Result, bail, ensure};
use rusqlite::params;
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Default, Deserialize)]
#[serde(default)]
pub(in crate::vault) struct Edit {
    #[serde(rename = "ref")]
    reference: String,
    name: String,
    version: String,
    add: Vec<String>,
    remove: Vec<String>,
    kind: String,
    target: String,
    mode: Option<u32>,
    mtime: Option<i64>,
}

impl Session<'_> {
    pub fn object(&self, b: &Bucket, reference: &str, deleted: bool) -> Result<Object> {
        // Prefer a unique ID prefix over a display name.
        for by_id in [true, false] {
            if by_id && reference.len() < 8 {
                continue;
            }
            let predicate = if !by_id {
                "name=?3"
            } else if reference.len() == 32 {
                "id=?3"
            } else {
                "substr(id,1,length(?3))=?3"
            };
            let mut q = self.db.prepare(&format!(
                "SELECT body FROM objects WHERE bucket=?1 AND deleted=?2 AND {predicate} LIMIT 2"
            ))?;
            let mut rows = q.query(params![b.id, deleted, reference])?;
            if let Some(row) = rows.next()? {
                let obj = auth::decode(&row.get::<_, Vec<u8>>(0)?)?;
                ensure!(rows.next()?.is_none(), "ambiguous object, use the ID");
                return Ok(obj);
            }
        }
        bail!("unknown object")
    }

    pub fn list(
        &self,
        b: &Bucket,
        deleted: bool,
        tags: &[String],
        after: &str,
        page: bool,
    ) -> Result<Value> {
        let mut q = self.db.prepare(
            "SELECT body FROM objects WHERE bucket=?1 AND deleted=?2 AND id>?3 ORDER BY id",
        )?;
        let mut rows = q.query(params![b.id, deleted, after])?;
        let mut items = vec![];
        let mut next = String::new();
        while let Some(row) = rows.next()? {
            let obj: Object = auth::decode(&row.get::<_, Vec<u8>>(0)?)?;
            let present = obj.tags.list();
            if !tags.iter().all(|tag| present.contains(&tag.as_str())) {
                continue;
            }
            if page && items.len() == 256 {
                next = items
                    .last()
                    .and_then(|v: &Value| v["id"].as_str())
                    .context("missing cursor")?
                    .to_owned();
                break;
            }
            items.push(obj.info()?);
        }
        if page {
            return Ok(json!({"objects":items,"next":next}));
        }
        if deleted {
            items.sort_by_key(|v| std::cmp::Reverse(v["modified_at"].as_i64()));
        }
        Ok(Value::Array(items))
    }

    pub fn conflicts(&self, b: &Bucket) -> Result<Value> {
        let objects = self.live_objects(b)?;
        let mut results = vec![];
        for (name, entry) in crate::vault::object::tree::render(&objects)? {
            if entry.conflict {
                let r = entry.revision;
                let copy = json!({"name":name,"blob":r.blob,"size":r.size,"kind":r.kind,
                    "mtime":r.mtime,"ts":r.ts,"by":r.by});
                results.push(json!({"object":entry.object.info()?,"copy":copy}));
            }
        }
        Ok(Value::Array(results))
    }

    pub(super) fn save(&self, b: &Bucket, obj: &Object) -> Result<Value> {
        self.db.execute(
            "INSERT INTO objects(bucket,id,name,deleted,body) VALUES(?1,?2,?3,?4,?5)
             ON CONFLICT(bucket,id) DO UPDATE SET
                 name=excluded.name, deleted=excluded.deleted, body=excluded.body",
            params![b.id, obj.id, obj.name.v, obj.head()?.deleted, encode(obj)?],
        )?;
        super::peer::index(self.db, &b.id, obj)?;
        obj.info()
    }

    pub fn put(&self, b: &Bucket, name: String, rev: Revision, tags: &[String]) -> Result<Value> {
        self.writable(b)?;
        let mut obj = Object::new(name, rev, &self.me.did, self.now)?;
        obj.tags.edit(tags, &[], self.now)?;
        self.save(b, &obj)
    }

    pub(super) fn revise(&self, b: &Bucket, mut obj: Object, rev: Revision) -> Result<Value> {
        let old = obj.clone();
        obj.revise(rev, &self.me.did, self.now)?;
        self.record_versions(b, &old, &obj)?;
        self.save(b, &obj)
    }

    pub fn replace(&self, b: &Bucket, previous: &Object, revision: Revision) -> Result<Value> {
        self.writable(b)?;
        let obj = self.object(b, &previous.id, false)?;
        ensure!(
            obj.id == previous.id && obj.heads == previous.heads,
            "content changed during upload"
        );
        let mut next = obj.head()?.clone();
        next.confirmed = false;
        ensure!(next.kind == "file", "can only replace file content");
        next.blob = revision.blob;
        next.size = revision.size;
        next.mtime = 0;
        self.revise(b, obj, next)
    }

    pub fn edit(&self, b: &Bucket, op: &str, edit: Edit) -> Result<Value> {
        self.writable(b)?;
        if op == "entries" {
            ensure!(
                matches!(edit.kind.as_str(), "dir" | "symlink"),
                "expected dir or symlink"
            );
            ensure!(
                (edit.kind == "dir") == edit.target.is_empty() && !edit.target.contains('\0'),
                "invalid link target"
            );
            return self.put(
                b,
                edit.name,
                Revision {
                    kind: edit.kind,
                    target: edit.target,
                    mode: edit.mode.unwrap_or_default(),
                    ..Default::default()
                },
                &[],
            );
        }
        let mut obj = self.object(b, &edit.reference, op == "restore")?;
        let mut next = obj.head()?.clone();
        next.confirmed = false;
        match op {
            "tag" => {
                obj.tags.edit(&edit.add, &edit.remove, self.now)?;
                return self.save(b, &obj);
            }
            "rename" => {
                check_name(&edit.name)?;
                let ts = self.now.max(
                    obj.name
                        .ts
                        .checked_add(1)
                        .context("name timestamp exhausted")?,
                );
                obj.name = Name {
                    v: edit.name,
                    by: self.me.did.clone(),
                    ts,
                };
                return self.save(b, &obj);
            }
            "resolve" => {
                if obj.conflicts()?.is_empty() {
                    return obj.info();
                }
            }
            "rm" => next.deleted = true,
            "restore" => {
                ensure!(
                    next.blob.is_empty() || self.roots.has(&next.blob),
                    "content unavailable"
                );
                next.deleted = false;
            }
            "attr" => {
                if let Some(mode) = edit.mode {
                    next.mode = mode;
                }
                if let Some(mtime) = edit.mtime {
                    next.mtime = mtime;
                }
            }
            "revert" => next = self.earlier(b, &obj.id, &edit.version)?,
            _ => bail!("unknown object operation"),
        }
        self.revise(b, obj, next)
    }

    pub fn content(&self, b: &Bucket, reference: &str, hash: &str) -> Result<(Object, Revision)> {
        self.allow(&b.id, "blob")?;
        let obj = self.object(b, reference, false)?;
        let head = if hash.is_empty() {
            obj.head()?
        } else {
            obj.heads
                .iter()
                .find(|rev| rev.blob == hash)
                .context("blob is not a current head")?
        };
        ensure!(!head.blob.is_empty(), "object is not a file");
        let rev = head.clone();
        Ok((obj, rev))
    }
}
