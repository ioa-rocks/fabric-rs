//! Storage paths are device-local. A workspace owns a private subtree
//! on each selected disk. Never adopt files from an operator's directory
//! or recreate missing storage while opening an existing placement.
use super::{Bucket, Session};
use crate::vault::blob::Blobs;
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, params};
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Path, PathBuf},
};

#[derive(Clone)]
pub(in crate::vault) struct Roots {
    pub default: Blobs,
    selected: BTreeMap<String, PathBuf>,
    available: BTreeMap<PathBuf, Blobs>,
    namespace: String,
}

// Resolve symlinks in existing ancestors, and reject unresolvable
// components. Check overlap before creating anything inside another tree.
pub(super) fn destination(path: &Path) -> Result<PathBuf> {
    let mut missing = Vec::new();
    for parent in path.ancestors() {
        match parent.symlink_metadata() {
            Ok(_) => {
                let mut resolved = parent.canonicalize()?;
                for part in missing.iter().rev() {
                    resolved.push(part);
                }
                return Ok(resolved);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                missing.push(parent.file_name().context("invalid path component")?);
            }
            Err(e) => return Err(e.into()),
        }
    }
    anyhow::bail!("invalid path")
}

impl Roots {
    pub(super) fn private_directories(&self) -> impl Iterator<Item = PathBuf> + '_ {
        self.selected.values().map(|p| p.join(&self.namespace))
    }

    pub(super) fn load(db: &Connection, default: &Blobs) -> Result<Self> {
        let token: String =
            db.query_row("SELECT token FROM storage_identity WHERE id=1", [], |row| {
                row.get(0)
            })?;
        ensure!(
            token.len() == 32 && token.bytes().all(|c| c.is_ascii_hexdigit()),
            "invalid storage identity"
        );
        let namespace = format!(".fabric-rs-{token}");
        let mut selected = BTreeMap::new();
        let mut available = BTreeMap::new();
        let mut q = db.prepare("SELECT bucket,path FROM placement_roots")?;
        let mut rows = q.query([])?;
        while let Some(row) = rows.next()? {
            let id: String = row.get(0)?;
            let path = PathBuf::from(row.get::<_, String>(1)?);
            if !available.contains_key(&path) {
                let base = path.join(&namespace);
                let blobs = base.join("blobs");
                if private(&base) && private(&blobs) && path.canonicalize().is_ok_and(|p| p == path)
                {
                    available.insert(path.clone(), default.on_disk(blobs));
                }
            }
            selected.insert(id, path);
        }
        Ok(Self {
            default: default.clone(),
            selected,
            available,
            namespace,
        })
    }

    pub fn configure(
        &self,
        db: &Connection,
        id: &str,
        mode: &str,
        root: Option<&str>,
    ) -> Result<()> {
        let Some(value) = (if mode == "none" { Some("") } else { root }) else {
            return Ok(());
        };
        if matches!(value, "" | "default") || Path::new(value) == self.default.root {
            db.execute("DELETE FROM placement_roots WHERE bucket=?1", [id])?;
            return Ok(());
        }
        let path = Path::new(value);
        ensure!(path.is_absolute(), "storage root must be absolute");
        super::mount::outside_mounts(db, path, None)?;
        if self.selected.values().any(|p| p == path) {
            ensure!(
                self.available.contains_key(path),
                "storage root unavailable: {}",
                path.display()
            );
        }
        let path = destination(path)?;
        super::mount::outside_mounts(db, &path.join(&self.namespace), None)?;
        super::folder::check_overlap(db, &path.join(&self.namespace))?;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&path)?;
        ensure!(path.canonicalize()? == path, "storage root moved");
        if path == self.default.root {
            db.execute("DELETE FROM placement_roots WHERE bucket=?1", [id])?;
            return Ok(());
        }
        let base = path.join(&self.namespace);
        for dir in [&base, &base.join("blobs")] {
            if !dir.try_exists()? {
                fs::DirBuilder::new().mode(0o700).create(dir)?;
            }
            ensure!(
                private(dir),
                "expected private storage at {}",
                dir.display()
            );
        }
        db.execute(
            "INSERT INTO placement_roots(bucket,path) VALUES(?1,?2)
            ON CONFLICT(bucket) DO UPDATE SET path=excluded.path",
            params![id, path.to_str().context("invalid root name")?],
        )?;
        Ok(())
    }

    pub fn configured(&self, id: &str) -> Option<&PathBuf> {
        self.selected.get(id)
    }

    pub fn storage(&self, id: &str) -> PathBuf {
        self.selected
            .get(id)
            .map(|path| path.join(&self.namespace).join("blobs"))
            .unwrap_or_else(|| self.default.root.clone())
    }

    pub fn writer(&self, id: &str) -> Result<&Blobs> {
        match self.selected.get(id) {
            Some(path) => self
                .available
                .get(path)
                .with_context(|| format!("storage root unavailable: {}", path.display())),
            None => Ok(&self.default),
        }
    }

    pub fn complete(&self) -> bool {
        self.selected
            .values()
            .all(|p| self.available.contains_key(p))
    }

    pub fn all(&self) -> impl Iterator<Item = &Blobs> {
        std::iter::once(&self.default).chain(self.available.values())
    }

    pub fn has(&self, hash: &str) -> bool {
        self.all().any(|b| b.has(hash))
    }

    pub fn locate(&self, id: &str, hash: &str) -> Option<&Blobs> {
        let primary = self.writer(id).ok();
        primary.filter(|b| b.has(hash)).or_else(|| {
            self.all()
                .filter(|b| primary.is_none_or(|p| b.root != p.root))
                .find(|b| b.has(hash))
        })
    }
}

fn private(path: &Path) -> bool {
    path.symlink_metadata()
        .is_ok_and(|m| m.is_dir() && m.mode() & 0o077 == 0)
}

impl Session<'_> {
    // The upload streamed outside the writer. Recheck admission and root
    // before publishing, inside the same transaction as the new reference.
    pub fn publish_upload(
        &self,
        id: &str,
        blobs: &Blobs,
        temp: &Path,
        hash: &str,
    ) -> Result<Bucket> {
        let b = self.bucket(id)?;
        self.writable(&b)?;
        ensure!(
            self.roots.writer(id)?.root == blobs.root,
            "storage root changed during upload"
        );
        blobs.publish(temp, hash)?;
        Ok(b)
    }
}
