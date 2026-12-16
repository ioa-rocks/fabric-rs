//! Namespace edits recheck the rendered paths inside the same SQLite
//! transaction as the changes. A directory move cannot commit half a tree.
use super::{Bucket, FsResult, Node, Object, Revision, Session, State, backend::check_current};
use crate::vault::{
    object::{Name, tree},
    store::project::links,
};
use anyhow::{Context, Result, ensure};
use fuser::{Errno, FileAttr, INodeNo, RenameFlags};
use std::ffi::OsStr;

fn check_free(s: &Session<'_>, b: &Bucket, path: &str) -> Result<()> {
    let live = s.live_objects(b)?;
    let rendered = tree::render(&live)?;
    ensure!(
        !rendered.contains_key(path)
            && !rendered.keys().any(|p| p.starts_with(&format!("{path}/"))),
        "path already occupied"
    );
    Ok(())
}

fn keep_parent(s: &Session<'_>, b: &Bucket, path: &str) -> Result<()> {
    let Some((parent, _)) = path.rsplit_once('/') else {
        return Ok(());
    };
    let prefix = format!("{parent}/");
    if !s
        .live_objects(b)?
        .iter()
        .any(|o| o.name.v == parent || o.name.v.starts_with(&prefix))
    {
        s.put(
            b,
            parent.to_string(),
            Revision {
                kind: "dir".into(),
                mtime: s.now,
                ..Default::default()
            },
            &[],
        )?;
    }
    Ok(())
}

fn tombstone(s: &Session<'_>, b: &Bucket, obj: Object) -> Result<()> {
    let rev = Revision {
        deleted: true,
        confirmed: false,
        ..obj.head()?.clone()
    };
    s.revise(b, obj, rev)?;
    Ok(())
}

impl State {
    pub fn create(&mut self, parent: INodeNo, name: &OsStr, mode: u32) -> FsResult<FileAttr> {
        let path = self.index.path(parent, name)?;
        if self.index.nodes.contains_key(&path) {
            return Err(Errno::EEXIST);
        }
        let ino = self.index.allocate();
        let rev = Revision {
            kind: "file".into(),
            mode: mode & 0o777,
            ..Default::default()
        };
        self.begin(
            Node {
                path,
                ino,
                object: None,
                secondary: false,
                rev,
            },
            true,
        )?;
        Ok(self.index.node(ino)?.attr(true))
    }

    pub fn entry(
        &mut self,
        parent: INodeNo,
        name: &OsStr,
        target: Option<String>,
    ) -> FsResult<FileAttr> {
        let path = self.index.path(parent, name)?;
        if self.index.nodes.contains_key(&path) {
            return Err(Errno::EEXIST);
        }
        let link = target.is_some();
        self.backend.transaction(true, move |s, b| {
            check_free(s, b, &path)?;
            let rev = Revision {
                kind: if link { "symlink" } else { "dir" }.into(),
                target: target.unwrap_or_default(),
                mtime: s.now,
                ..Default::default()
            };
            s.put(b, path.clone(), rev, &[])?;
            if link {
                links::validate_one(&tree::render(&s.live_objects(b)?)?, &path)?;
            }
            Ok(())
        })?;
        self.refresh()?;
        Ok(self.index.lookup(parent, name)?.attr(true))
    }

    pub fn remove(&mut self, parent: INodeNo, name: &OsStr, dir: bool) -> FsResult<()> {
        let node = self.index.lookup(parent, name)?.clone();
        if (node.rev.kind == "dir") != dir {
            return Err(if dir { Errno::ENOTDIR } else { Errno::EISDIR });
        }
        if dir && self.index.children(node.ino)?.len() > 2 {
            return Err(Errno::ENOTEMPTY);
        }
        let ino = node.ino;
        self.backend.transaction(true, move |s, b| {
            if dir {
                let prefix = format!("{}/", node.path);
                ensure!(
                    !s.live_objects(b)?
                        .iter()
                        .any(|o| o.name.v.starts_with(&prefix)),
                    "directory has children"
                );
            }
            if let Some(obj) = check_current(s, b, &node)? {
                if node.secondary {
                    let winner = obj.head()?.clone();
                    s.revise(b, obj, winner)?;
                } else {
                    tombstone(s, b, obj)?;
                }
                keep_parent(s, b, &node.path)?;
            }
            Ok(())
        })?;
        if let Some(w) = self.writers.get_mut(&ino) {
            w.unlinked = true;
        }
        self.index.invalidate();
        Ok(())
    }

    pub fn rename(
        &mut self,
        parent: INodeNo,
        name: &OsStr,
        to: INodeNo,
        new_name: &OsStr,
        flags: RenameFlags,
    ) -> FsResult<()> {
        if !(flags - RenameFlags::RENAME_NOREPLACE).is_empty() {
            return Err(Errno::ENOTSUP);
        }
        let src = self.index.lookup(parent, name)?.clone();
        let path = self.index.path(to, new_name)?;
        if src.path == path {
            return Ok(());
        }
        if src.secondary {
            return Err(Errno::EPERM);
        }
        let dest = self.index.nodes.get(&path).cloned();
        let prefix = format!("{}/", src.path);
        if path.starts_with(&prefix) {
            return Err(Errno::EINVAL);
        }
        if let Some(existing) = &dest {
            if flags.contains(RenameFlags::RENAME_NOREPLACE) {
                return Err(Errno::EEXIST);
            }
            if existing.secondary || existing.rev.kind != "file" || src.rev.kind != "file" {
                return Err(Errno::ENOTSUP);
            }
        }
        if self.writers.values().any(|w| {
            w.node.path == path || w.node.path == src.path || w.node.path.starts_with(&prefix)
        }) {
            return Err(Errno::EBUSY);
        }
        self.backend.transaction(true, move |s, b| {
            let old = check_current(s, b, &src)?;
            if let Some(dest) = dest {
                let target = check_current(s, b, &dest)?.context("missing destination")?;
                // Editors commonly rename a new temporary file over a
                // document. Preserve the destination's ID, tags and history.
                s.revise(b, target, src.rev.clone())?;
                tombstone(s, b, old.context("missing source")?)?;
            } else {
                check_free(s, b, &path)?;
                let mut moving = vec![];
                if let Some(old) = old {
                    moving.push((old, path.clone()));
                }
                if src.rev.kind == "dir" {
                    for child in s.live_objects(b)? {
                        if let Some(suffix) = child.name.v.strip_prefix(&prefix) {
                            let next = format!("{path}/{suffix}");
                            moving.push((child, next));
                        }
                    }
                }
                ensure!(!moving.is_empty(), "missing source");
                for (mut obj, next) in moving {
                    obj.name = Name {
                        v: next,
                        ts: s.now.max(obj.name.ts.saturating_add(1)),
                        by: s.me.did.clone(),
                    };
                    s.save(b, &obj)?;
                }
                let live = s.live_objects(b)?;
                let tree = tree::render(&live)?;
                for (name, entry) in &tree {
                    if entry.revision.kind == "symlink"
                        && (name == &path || name.starts_with(&format!("{path}/")))
                    {
                        links::validate_one(&tree, name)?;
                    }
                }
            }
            keep_parent(s, b, &src.path)
        })
    }

    pub fn setattr(
        &mut self,
        ino: INodeNo,
        size: Option<u64>,
        mode: Option<u32>,
        mtime: Option<i64>,
    ) -> FsResult<FileAttr> {
        if !self.backend.write {
            return Err(Errno::EROFS);
        }
        let node = self.index.node(ino)?.clone();
        if node.rev.kind != "file" {
            return Ok(node.attr(true));
        }
        let temporary = size.is_some() && !self.writers.contains_key(&ino);
        if temporary {
            self.begin(node.clone(), size == Some(0))?;
        }
        if let Some(w) = self.writers.get_mut(&ino) {
            w.change(size, mode, mtime)?;
            self.index.insert(w.node.clone());
            if temporary {
                self.sync(ino, true)?;
            }
        } else if mode.is_some() || mtime.is_some() {
            if node.secondary {
                return Err(Errno::EPERM);
            }
            self.backend.transaction(true, move |s, b| {
                let obj = check_current(s, b, &node)?.context("missing object")?;
                let mut rev = node.rev;
                if let Some(mode) = mode {
                    rev.mode = mode & 0o777;
                }
                if let Some(mtime) = mtime {
                    rev.mtime = mtime;
                }
                s.revise(b, obj, rev)?;
                Ok(())
            })?;
        }
        self.refresh()?;
        Ok(self.index.node(ino)?.attr(true))
    }
}
