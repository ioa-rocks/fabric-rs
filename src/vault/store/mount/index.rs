//! Inodes survive metadata refresh and object rename. A conflict copy has
//! its own identity. Missing parent directories are implicit.
use super::{FsResult, Object, Revision};
use crate::vault::{check_name, object::tree, store::project::links};
use fuser::{Errno, FileAttr, FileType, INodeNo};
use std::{
    collections::BTreeMap,
    ffi::OsStr,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[derive(Clone)]
pub(super) struct Node {
    pub ino: INodeNo,
    pub path: String,
    pub object: Option<Object>,
    pub rev: Revision,
    pub secondary: bool,
}

impl Node {
    pub fn kind(&self) -> FileType {
        match self.rev.kind.as_str() {
            "dir" => FileType::Directory,
            "symlink" => FileType::Symlink,
            _ => FileType::RegularFile,
        }
    }

    pub fn attr(&self, write: bool) -> FileAttr {
        let r = &self.rev;
        let time = if r.mtime != 0 { r.mtime } else { r.ts };
        let mtime = system_time(time);
        let size = if r.kind == "symlink" {
            r.target.len() as u64
        } else {
            r.size
        };
        let perm = match self.kind() {
            FileType::Directory => {
                if write {
                    0o700
                } else {
                    0o500
                }
            }
            FileType::Symlink => 0o777,
            _ => {
                (if write && !self.secondary {
                    0o600
                } else {
                    0o400
                }) | (r.mode & 0o111) as u16
            }
        };
        FileAttr {
            ino: self.ino,
            kind: self.kind(),
            size,
            blocks: size.div_ceil(512),
            perm,
            atime: mtime,
            mtime,
            ctime: system_time(r.ts),
            crtime: system_time(self.object.as_ref().map_or(0, |o| o.created_at)),
            nlink: if r.kind == "dir" { 2 } else { 1 },
            uid: rustix::process::geteuid().as_raw(),
            gid: rustix::process::getegid().as_raw(),
            rdev: 0,
            blksize: 4096,
            flags: 0,
        }
    }
}

fn system_time(ns: i64) -> SystemTime {
    if ns < 0 {
        UNIX_EPOCH - Duration::from_nanos(ns.unsigned_abs())
    } else {
        UNIX_EPOCH + Duration::from_nanos(ns as u64)
    }
}

#[derive(Default)]
pub(super) struct Index {
    pub nodes: BTreeMap<String, Node>,
    paths: BTreeMap<INodeNo, String>,
    ids: BTreeMap<String, INodeNo>,
    next: u64,
    loaded: Option<(u64, Instant)>,
}

impl Index {
    pub fn stale(&self, generation: u64) -> bool {
        self.loaded.is_none_or(|(epoch, when)| {
            epoch != generation || when.elapsed() >= Duration::from_secs(1)
        })
    }

    pub fn invalidate(&mut self) {
        self.loaded = None;
    }

    pub fn allocate(&mut self) -> INodeNo {
        self.next = self.next.max(1) + 1;
        INodeNo(self.next)
    }

    fn number(&mut self, key: String) -> INodeNo {
        if let Some(ino) = self.ids.get(&key) {
            return *ino;
        }
        let ino = self.allocate();
        self.ids.insert(key, ino);
        ino
    }

    pub fn bind(&mut self, id: String, ino: INodeNo) {
        self.ids.insert(id, ino);
        self.invalidate();
    }

    pub fn insert(&mut self, node: Node) {
        if let Some(old) = self.paths.insert(node.ino, node.path.clone())
            && old != node.path
        {
            self.nodes.remove(&old);
        }
        if let Some(old) = self.nodes.insert(node.path.clone(), node.clone())
            && old.ino != node.ino
        {
            self.paths.remove(&old.ino);
        }
    }

    fn directory(&mut self, path: &str) {
        if self.nodes.contains_key(path) {
            return;
        }
        let ino = if path.is_empty() {
            INodeNo::ROOT
        } else {
            self.number(format!("dir:{path}"))
        };
        self.insert(Node {
            path: path.into(),
            ino,
            object: None,
            secondary: false,
            rev: Revision {
                kind: "dir".into(),
                ..Default::default()
            },
        });
    }

    pub fn load(&mut self, generation: u64, objects: Vec<Object>) -> FsResult<()> {
        let tree = tree::render(&objects).map_err(|_| Errno::EIO)?;
        self.nodes.clear();
        self.paths.clear();
        self.directory("");
        for (path, entry) in &tree {
            if entry.revision.kind == "symlink" && links::validate_one(&tree, path).is_err() {
                continue;
            }
            for (i, _) in path.match_indices('/') {
                self.directory(&path[..i]);
            }
            let obj = entry.object;
            let key = if obj.heads.last() == Some(entry.revision) {
                obj.id.clone()
            } else {
                format!("{}:{path}:{}", obj.id, entry.revision.ts)
            };
            let ino = self.number(key);
            self.insert(Node {
                ino,
                path: path.clone(),
                object: Some(obj.clone()),
                secondary: obj.heads.last() != Some(entry.revision),
                rev: entry.revision.clone(),
            });
        }
        self.ids.retain(|_, ino| self.paths.contains_key(ino));
        self.loaded = Some((generation, Instant::now()));
        Ok(())
    }

    pub fn node(&self, ino: INodeNo) -> FsResult<&Node> {
        self.paths
            .get(&ino)
            .and_then(|p| self.nodes.get(p))
            .ok_or(Errno::ENOENT)
    }

    pub fn path(&self, parent: INodeNo, name: &OsStr) -> FsResult<String> {
        let p = self.node(parent)?;
        if p.rev.kind != "dir" {
            return Err(Errno::ENOTDIR);
        }
        let leaf = name.to_str().ok_or(Errno::EINVAL)?;
        if leaf.contains('/') || check_name(leaf).is_err() {
            return Err(Errno::EINVAL);
        }
        Ok(if p.path.is_empty() {
            leaf.into()
        } else {
            format!("{}/{leaf}", p.path)
        })
    }

    pub fn lookup(&self, parent: INodeNo, name: &OsStr) -> FsResult<&Node> {
        self.nodes
            .get(&self.path(parent, name)?)
            .ok_or(Errno::ENOENT)
    }

    pub fn children(&self, ino: INodeNo) -> FsResult<Vec<(INodeNo, FileType, String)>> {
        let node = self.node(ino)?;
        if node.rev.kind != "dir" {
            return Err(Errno::ENOTDIR);
        }
        let parent = node.path.rsplit_once('/').map_or("", |p| p.0);
        let mut entries = vec![
            (ino, FileType::Directory, ".".into()),
            (
                self.nodes.get(parent).ok_or(Errno::ESTALE)?.ino,
                FileType::Directory,
                "..".into(),
            ),
        ];
        for (path, child) in &self.nodes {
            let (dir, leaf) = path.rsplit_once('/').unwrap_or(("", path));
            if !leaf.is_empty() && dir == node.path {
                entries.push((child.ino, child.kind(), leaf.into()))
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refresh_preserves_inode_on_rename_and_reserves_parent_paths() {
        let mut index = Index::default();
        let mut obj = Object::new(
            "before".into(),
            Revision {
                kind: "file".into(),
                blob: "abc".into(),
                ..Default::default()
            },
            "one",
            1,
        )
        .unwrap();
        index.load(1, vec![obj.clone()]).unwrap();
        let ino = index.nodes["before"].ino;
        assert!(index.stale(2));
        obj.name.v = "deep/folder/after".into();
        index.load(2, vec![obj]).unwrap();
        assert_eq!(index.node(ino).unwrap().path, "deep/folder/after");
        let folder = index.nodes["deep/folder"].ino;
        assert_eq!(index.children(folder).unwrap()[2].0, ino);
        for invalid in ["..", ".", "", "a/b"] {
            assert_eq!(index.path(folder, OsStr::new(invalid)), Err(Errno::EINVAL));
        }
        index.load(3, vec![]).unwrap();
        assert_eq!(index.node(ino).err(), Some(Errno::ENOENT));
        assert_eq!(index.children(INodeNo::ROOT).unwrap().len(), 2);
    }

    #[test]
    fn a_bad_link_cannot_hide_valid_files_or_escape_by_chaining() {
        let link = |name: &str, target: &str| {
            Object::new(
                name.into(),
                Revision {
                    kind: "symlink".into(),
                    target: target.into(),
                    ..Default::default()
                },
                "one",
                1,
            )
            .unwrap()
        };
        let mut index = Index::default();
        index
            .load(
                1,
                vec![
                    link("d/up", ".."),
                    link("d/escape", "up/../outside"),
                    link("valid", "d/up"),
                    link("cycle", "cycle"),
                ],
            )
            .unwrap();
        assert!(index.nodes.contains_key("valid"));
        assert!(!index.nodes.contains_key("d/escape"));
        assert!(!index.nodes.contains_key("cycle"));
    }
}
