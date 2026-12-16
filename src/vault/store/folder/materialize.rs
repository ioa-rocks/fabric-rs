//! Publish only verified snapshots. Use no-replace for new paths, and
//! check the actual displaced inode before retiring a tracked copy.
use super::{Dir, Folder, Manifest, Revision, Stamp, Tracked, View, disk::regular, import::same};
use crate::vault::{object::tree, store::project::copy_verified};
use anyhow::{Context, Result, ensure};
use rustix::fs::{CWD, RenameFlags, renameat_with};
use std::{
    fs,
    io::ErrorKind,
    os::unix::fs::{DirBuilderExt, MetadataExt, symlink},
    path::Path,
};

impl View {
    pub fn publish(&self, folder: &Folder, next: &mut Manifest) -> Result<()> {
        let dir = folder.open()?;
        let tree = tree::render(&self.objects)?;
        let mut errors = vec![];
        // Retire stale paths deepest first, e.g. when a directory becomes a file.
        for (name, old) in self.tracked.iter().rev() {
            if tree.contains_key(name) || self.held.contains(&old.object.id) {
                continue;
            }
            match retire(&dir, name, old) {
                Ok(()) => {
                    next.remove(name);
                }
                Err(e) => errors.push(format!("{name}: {e}")),
            }
        }
        for (name, entry) in &tree {
            let rev = entry.revision;
            if self.held.contains(&entry.object.id)
                || self.filter.skip(name, &rev.kind)
                || self.filter.excluded.contains(name)
            {
                continue;
            }
            let old = self.tracked.get(name);
            let stamp = if let Some(old) = old
                && same(&old.rev, rev)
            {
                old.stamp.clone()
            } else {
                let source = self
                    .roots
                    .locate(&folder.id, &rev.blob)
                    .map(|b| b.path(&rev.blob))
                    .transpose()?;
                if rev.kind == "file" && source.is_none() {
                    continue;
                }
                match install(&dir, name, rev, source.as_deref(), old) {
                    Ok(stamp) => stamp,
                    Err(e) => {
                        errors.push(format!("{name}: {e}"));
                        continue;
                    }
                }
            };
            next.insert(name.clone(), Tracked::from_entry(entry, stamp));
        }
        ensure!(errors.is_empty(), "{}", errors.join("\n"));
        Ok(())
    }
}

impl Tracked {
    pub fn verify(&self, path: &Path) -> Result<()> {
        ensure!(
            Stamp::from(&path.symlink_metadata()?) == self.stamp,
            "changed since scan"
        );
        if self.rev.kind == "file" {
            let mut f = regular(path)?;
            let mut hasher = blake3::Hasher::new();
            hasher.update_reader(&mut f)?;
            ensure!(
                hasher.finalize().to_hex().as_str() == self.rev.blob
                    && Stamp::from(&f.metadata()?) == self.stamp,
                "working file differs from recorded content"
            );
        } else if self.rev.kind == "symlink" {
            ensure!(
                fs::read_link(path)? == Path::new(&self.rev.target),
                "link changed since scan"
            );
        }
        Ok(())
    }
}

// Never recursively clean a directory that could contain a user's file.
// If rollback collides with a newer edit, leave the displaced path intact.
fn swap(dest: &Path, staged: &Path, old: &Tracked, replacing: bool) -> Result<()> {
    if old.rev.kind == "dir" {
        let current = dest.symlink_metadata()?;
        ensure!(
            current.is_dir() && current.ino() == old.stamp.inode && current.dev() == old.stamp.dev,
            "directory changed since scan"
        );
    } else {
        old.verify(dest)?;
    }
    let flags = if replacing {
        RenameFlags::EXCHANGE
    } else {
        RenameFlags::NOREPLACE
    };
    renameat_with(CWD, dest, CWD, staged, flags)?;
    let retire = || -> Result<()> {
        if old.rev.kind == "dir" {
            let moved = staged.symlink_metadata()?;
            ensure!(
                moved.ino() == old.stamp.inode && moved.dev() == old.stamp.dev,
                "directory changed since scan"
            );
            fs::remove_dir(staged)?
        } else {
            old.verify(staged)?;
            fs::remove_file(staged)?
        }
        Ok(())
    };
    if let Err(e) = retire() {
        renameat_with(CWD, staged, CWD, dest, flags)
            .with_context(|| format!("preserved displaced file at {}", staged.display()))?;
        return Err(e);
    }
    Ok(())
}

fn scratch(parent: &Dir) -> Result<std::path::PathBuf> {
    Ok(tempfile::Builder::new()
        .prefix(".vault-stage-")
        .tempdir_in(parent.path())?
        .keep())
}

fn retire(dir: &Dir, name: &str, old: &Tracked) -> Result<()> {
    let (parent, leaf) = dir.parent(name, false)?;
    let dest = parent.path().join(leaf);
    if old.rev.kind == "dir" {
        // A directory may have acquired children. Retire only its record.
        if dest.symlink_metadata()?.is_dir() && dest.read_dir()?.next().is_some() {
            return Ok(());
        }
    }
    let tmp = scratch(&parent)?;
    let result = swap(&dest, &tmp.join("entry"), old, false);
    let _ = fs::remove_dir(&tmp);
    result
}

fn install(
    dir: &Dir,
    name: &str,
    rev: &Revision,
    source: Option<&Path>,
    old: Option<&Tracked>,
) -> Result<Stamp> {
    if rev.kind == "symlink" {
        check_link(dir, name, &rev.target)?;
    }
    let (parent, leaf) = dir.parent(name, true)?;
    let dest = parent.path().join(leaf);
    if old.is_none() && rev.kind == "dir" && dest.symlink_metadata().is_ok_and(|m| m.is_dir()) {
        return Ok(Stamp::from(&dest.symlink_metadata()?));
    }
    let tmp = scratch(&parent)?;
    let stage = tmp.join("entry");
    let mut staged = None;
    let mut publish = || -> Result<Stamp> {
        match rev.kind.as_str() {
            "file" => copy_verified(source.context("missing content")?, &stage, rev, 0o600)?,
            "dir" => fs::DirBuilder::new().mode(0o700).create(&stage)?,
            "symlink" => symlink(&rev.target, &stage)?,
            _ => anyhow::bail!("unsupported entry"),
        }
        let stamp = Stamp::from(&stage.symlink_metadata()?);
        staged = Some(stamp.clone());
        if let Some(old) = old {
            swap(&dest, &stage, old, true)?;
        } else {
            renameat_with(CWD, &stage, CWD, &dest, RenameFlags::NOREPLACE)?;
        }
        Ok(stamp)
    };
    let result = publish();
    // Cleanup only the inode we staged. A failed rollback may have
    // left a user's newer file at the same name.
    if let Some(expected) = staged
        && stage
            .symlink_metadata()
            .is_ok_and(|m| Stamp::from(&m) == expected)
    {
        if rev.kind == "dir" {
            let _ = fs::remove_dir(&stage);
        } else {
            let _ = fs::remove_file(&stage);
        }
    }
    let _ = fs::remove_dir(&tmp);
    result
}

// A user can have ignored or untracked links on disk. Refuse to route a
// newly created link through any of them, even when its text looks local.
pub(super) fn check_link(dir: &Dir, name: &str, target: &str) -> Result<()> {
    ensure!(!target.starts_with('/'), "absolute symlink");
    let mut parts: Vec<_> = name.split('/').collect();
    parts.pop();
    for part in target.split('/') {
        match part {
            "." | "" => continue,
            ".." => {
                ensure!(parts.pop().is_some(), "symlink escapes folder");
                continue;
            }
            _ => parts.push(part),
        }
        let mut parent = dir.path();
        for p in &parts {
            parent.push(p);
            match parent.symlink_metadata() {
                Ok(m) => ensure!(!m.is_symlink(), "symlink chain"),
                Err(e) if e.kind() == ErrorKind::NotFound => break,
                Err(e) => return Err(e.into()),
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::object::Object;

    fn file(data: &[u8]) -> Revision {
        Revision {
            kind: "file".into(),
            size: data.len() as u64,
            blob: blake3::hash(data).to_hex().to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn writes_since_scan_survive_both_replacement_and_retirement() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let dir = Dir::open(temp.path())?;
        let name = "note";
        let path = temp.path().join(name);
        fs::write(&path, b"first")?;
        let rev = file(b"first");
        let old = Tracked {
            object: Object::new(name.into(), rev.clone(), "a", 1)?,
            rev,
            stamp: Stamp::from(&path.symlink_metadata()?),
        };
        let other = temp.path().join("other");
        fs::write(&other, b"new")?;
        let stamp = path.metadata()?.modified()?;
        fs::write(&path, b"local")?;
        fs::File::open(&path)?.set_modified(stamp)?;
        assert!(install(&dir, name, &file(b"new"), Some(&other), Some(&old)).is_err());
        assert!(retire(&dir, name, &old).is_err());
        assert!(install(&dir, name, &file(b"new"), Some(&other), None).is_err());
        assert_eq!(fs::read(&path)?, b"local");
        assert_eq!(fs::read_dir(temp.path())?.count(), 2);
        Ok(())
    }
}
