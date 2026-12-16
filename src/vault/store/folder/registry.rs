//! Device-local declarations. An absent volume stays absent until the
//! original directory and marker are both back, even after a restart.
use super::{Bucket, Dir, Folder, Session};
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use std::{fs, os::unix::fs::DirBuilderExt, path::Path};

fn disjoint(a: &Path, b: &Path) -> Result<()> {
    ensure!(
        !a.starts_with(b) && !b.starts_with(a),
        "overlapping folder or Vault storage"
    );
    Ok(())
}

pub(in crate::vault::store) fn check_overlap(db: &Connection, path: &Path) -> Result<()> {
    let mut q = db.prepare("SELECT dir FROM folders")?;
    for dir in q.query_map([], |r| r.get::<_, String>(0))? {
        disjoint(path, Path::new(&dir?))?;
    }
    Ok(())
}

impl Session<'_> {
    pub(in crate::vault) fn folder_path(&self, id: &str) -> Result<Option<String>> {
        Ok(self
            .db
            .query_row("SELECT dir FROM folders WHERE bucket=?1", [id], |r| {
                r.get(0)
            })
            .optional()?)
    }

    fn marker(&self, id: &str) -> Result<String> {
        let token: String =
            self.db
                .query_row("SELECT token FROM storage_identity WHERE id=1", [], |r| {
                    r.get(0)
                })?;
        Ok(format!("fabric-rs {token} {id}\n"))
    }

    pub(super) fn folder_bucket(&self, dir: &str) -> Result<Bucket> {
        let id: String = self
            .db
            .query_row("SELECT bucket FROM folders WHERE dir=?1", [dir], |r| {
                r.get(0)
            })
            .context("unknown folder")?;
        self.bucket(&id)
    }

    pub(super) fn folder(&self, dir: String) -> Result<Folder> {
        let b = self.folder_bucket(&dir)?;
        self.writable(&b)?;
        self.allow(&b.id, "blob")?;
        Ok(Folder {
            dir,
            token: self.marker(&b.id)?,
            blobs: self.roots.writer(&b.id)?.clone(),
            id: b.id,
            policy: b.policy,
        })
    }

    pub(super) fn declare(&self, reference: &str, path: &Path) -> Result<String> {
        ensure!(self.online, "folder placement needs a running node");
        let b = self.bucket(reference)?;
        self.allow(&b.id, "write")?;
        self.allow(&b.id, "blob")?;
        self.roots.writer(&b.id)?;
        ensure!(path.is_absolute(), "folder path must be absolute");
        if let Some(dir) = self.folder_path(&b.id)? {
            ensure!(path == Path::new(&dir), "already placed as a folder");
            self.folder(dir.clone())?.open()?;
            return Ok(dir);
        }
        super::super::mount::outside_mounts(self.db, path, None)?;
        let dest = super::super::roots::destination(path)?;
        super::super::mount::outside_mounts(self.db, &dest, None)?;
        let workspace = self
            .blobs
            .root
            .ancestors()
            .nth(3)
            .context("missing workspace")?;
        disjoint(&dest, workspace)?;
        check_overlap(self.db, &dest)?;
        for base in self.roots.private_directories() {
            disjoint(&dest, &base)?;
        }
        ensure!(!path.is_symlink(), "expected a directory, found a link");
        let dir = dest.to_str().context("invalid folder name")?;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dest)?;
        Dir::open(&dest)?.mark(&self.marker(&b.id)?)?;
        self.db
            .execute("UPDATE buckets SET mode='full' WHERE id=?1", [&b.id])?;
        self.db
            .execute("DELETE FROM cache_limits WHERE bucket=?1", [&b.id])?;
        self.db.execute(
            "INSERT INTO folders(bucket,dir) VALUES(?1,?2)",
            params![b.id, dir],
        )?;
        Ok(dir.to_owned())
    }

    pub(super) fn folder_dirs(&self) -> Result<Vec<String>> {
        let mut q = self
            .db
            .prepare("SELECT bucket,dir FROM folders ORDER BY dir")?;
        let mut rows = q.query([])?;
        let mut dirs = vec![];
        while let Some(row) = rows.next()? {
            let id: String = row.get(0)?;
            if self.policy.access(&id).permits("write") {
                dirs.push(row.get(1)?);
            }
        }
        Ok(dirs)
    }

    pub(in crate::vault) fn folders(&self) -> Result<Vec<Value>> {
        let mut out = vec![];
        for b in self.catalog(None)? {
            if let Some(dir) = self.folder_path(&b.id)? {
                out.push(self.folder_info(&b, &dir)?);
            }
        }
        Ok(out)
    }

    pub(in crate::vault::store) fn folder_available(&self, b: &Bucket, dir: &str) -> bool {
        Dir::open(Path::new(dir))
            .and_then(|d| d.verify(&self.marker(&b.id)?))
            .is_ok()
    }

    pub(super) fn folder_info(&self, b: &Bucket, dir: &str) -> Result<Value> {
        let available = self.folder_available(b, dir);
        let (last, ignored, excluded, error, files): (i64, i64, i64, String, i64) =
            self.db.query_row(
                "SELECT last_scan,ignored,excluded,error,
             (SELECT count(*) FROM folder_entries WHERE bucket=?1) FROM folders WHERE bucket=?1",
                [&b.id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )?;
        let stats = self.summary(b)?;
        let mut up = 0;
        let mut down = 0;
        let mut q = self.db.prepare(
            "SELECT EXISTS(SELECT 1 FROM locations
             WHERE bucket=?1 AND hash=?2 AND node<>?3 AND form='whole')",
        )?;
        for obj in self.live_objects(b)? {
            for r in obj
                .heads
                .iter()
                .filter(|r| !r.deleted && !r.blob.is_empty())
            {
                if !self.roots.has(&r.blob) {
                    down += 1
                } else if !q.query_row(params![b.id, r.blob, self.me.peer.to_string()], |r| {
                    r.get::<_, bool>(0)
                })? {
                    up += 1
                }
            }
        }
        Ok(
            json!({"bucket":b.id,"dir":dir,"name":b.name,"available":available,"open":self.online && available,
            "last_scan":last,"files":files,"pending_up":up,"pending_down":down,"conflicts":stats.conflicts,
            "held":stats.held_deletions,"excluded_repos":excluded,"ignored":ignored,"error":error}),
        )
    }
}
