//! One-shot read-only directory export. Copy into a private sibling,
//! checking each digest. Publish the complete snapshot with one rename.
pub(super) mod links;

use super::{Bucket, Roots, Session, Store};
use crate::{
    auth,
    vault::object::{Object, Revision, tree::render},
};
use anyhow::{Context, Result, ensure};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    time::{Duration, UNIX_EPOCH},
};

impl Session<'_> {
    pub(super) fn live_objects(&self, b: &Bucket) -> Result<Vec<Object>> {
        let mut q = self
            .db
            .prepare("SELECT body FROM objects WHERE bucket=?1 AND deleted=0 ORDER BY id")?;
        let mut rows = q.query([&b.id])?;
        let mut objects = vec![];
        while let Some(row) = rows.next()? {
            objects.push(auth::decode(&row.get::<_, Vec<u8>>(0)?)?);
        }
        Ok(objects)
    }
}

impl Store {
    pub async fn project(&self, reference: String, dir: PathBuf) -> Result<usize> {
        ensure!(dir.is_absolute(), "projection needs an absolute directory");
        self.check_mount_path(dir.clone()).await?;
        let (id, objects, roots) = self
            .local(move |s| {
                let b = s.bucket(&reference)?;
                s.allow(&b.id, "blob")?;
                let objects = s.live_objects(&b)?;
                Ok((b.id, objects, s.roots.clone()))
            })
            .await?;
        let bucket = id.clone();
        let (staged, dir, count) =
            tokio::task::spawn_blocking(move || stage(&dir, &bucket, &objects, &roots)).await??;
        self.local(move |s| {
            s.bucket(&id)?;
            s.allow(&id, "blob")?;
            check_destination(&dir, &s.roots)?;
            fs::rename(staged.path(), dir)?;
            let _ = staged.keep();
            Ok(count)
        })
        .await
    }
}

fn outside_storage(dir: &Path, roots: &Roots) -> Result<()> {
    for blobs in roots.all() {
        let managed = blobs.root.parent().context("missing Vault directory")?;
        ensure!(
            !dir.starts_with(managed),
            "cannot project inside Vault storage"
        );
    }
    Ok(())
}

fn check_destination(dir: &Path, roots: &Roots) -> Result<()> {
    outside_storage(dir, roots)?;
    match dir.symlink_metadata() {
        Ok(meta) => ensure!(
            meta.is_dir() && dir.read_dir()?.next().is_none(),
            "use a new or empty projection directory"
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        Err(e) => return Err(e.into()),
    }
    Ok(())
}

fn stage(
    dir: &Path,
    bucket: &str,
    objects: &[Object],
    roots: &Roots,
) -> Result<(tempfile::TempDir, PathBuf, usize)> {
    let name = dir.file_name().context("invalid projection directory")?;
    let parent = dir.parent().context("invalid projection parent")?;
    let tree = render(objects)?;
    links::validate(&tree)?;
    // Check before creating any missing ancestor, including under a
    // symlink that resolves into the local store.
    let ancestor = parent
        .ancestors()
        .find(|p| p.exists())
        .context("no projection parent")?;
    outside_storage(&ancestor.canonicalize()?, roots)?;
    fs::create_dir_all(parent)?;
    let parent = parent.canonicalize()?;
    let dir = parent.join(name);
    check_destination(&dir, roots)?;
    let temp = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(&parent)?;
    let mut count = 0;
    let mut links = vec![];
    for (name, entry) in tree {
        let dest = temp.path().join(&name);
        let r = entry.revision;
        match r.kind.as_str() {
            "dir" => fs::create_dir_all(&dest)?,
            "symlink" => links.push((dest, &r.target)),
            "file" => {
                let Some(blobs) = roots.locate(bucket, &r.blob) else {
                    continue;
                };
                copy_verified(&blobs.path(&r.blob)?, &dest, r, 0o444)?;
            }
            _ => anyhow::bail!("invalid entry kind"),
        }
        count += 1;
    }
    // No file write can follow a link in the output tree.
    for (dest, target) in links {
        fs::create_dir_all(dest.parent().context("invalid link path")?)?;
        symlink(target, dest)?;
    }
    Ok((temp, dir, count))
}

pub(super) fn copy_verified(source: &Path, dest: &Path, r: &Revision, mode: u32) -> Result<()> {
    fs::create_dir_all(dest.parent().context("invalid output path")?)?;
    let mut input = File::open(source)?;
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dest)?;
    let mut hash = blake3::Hasher::new();
    let mut buf = vec![0; 128 * 1024];
    loop {
        let n = input.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
        output.write_all(&buf[..n])?;
    }
    ensure!(
        hash.finalize().to_hex().as_str() == r.blob,
        "projection failed blob verification"
    );
    if r.mtime != 0 {
        let delta = Duration::from_nanos(r.mtime.unsigned_abs());
        let when = if r.mtime < 0 {
            UNIX_EPOCH.checked_sub(delta)
        } else {
            UNIX_EPOCH.checked_add(delta)
        };
        output.set_modified(when.context("invalid modification time")?)?;
    }
    output.set_permissions(fs::Permissions::from_mode(mode | (r.mode & 0o111)))?;
    output.sync_all()?;
    Ok(())
}
