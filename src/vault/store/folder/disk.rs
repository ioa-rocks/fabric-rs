//! Anchor every lookup to a directory descriptor. Never traverse a link,
//! including an ancestor substituted between the walk and publication.
use anyhow::{Context, Result, ensure};
use rustix::fs::{Mode, OFlags, open, openat};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
};

pub(super) const MARKER: &str = ".vault-folder";
const DIR: OFlags = OFlags::DIRECTORY
    .union(OFlags::RDONLY)
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW);

pub(super) struct Dir(File);

impl Dir {
    pub fn open(path: &Path) -> Result<Self> {
        ensure!(path.canonicalize()? == path, "folder moved");
        let dir = Self(open(path, DIR, Mode::empty())?.into());
        ensure!(fs::read_link(dir.path())? == path, "folder moved");
        Ok(dir)
    }

    pub fn path(&self) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.0.as_raw_fd()))
    }

    pub fn child(&self, name: &str) -> Result<Self> {
        Ok(Self(openat(&self.0, name, DIR, Mode::empty())?.into()))
    }

    pub fn parent<'a>(&self, name: &'a str, create: bool) -> Result<(Self, &'a str)> {
        crate::vault::check_name(name)?;
        let mut parts = name.split('/');
        let leaf = parts.next_back().context("empty path")?;
        let mut dir = Self(self.0.try_clone()?);
        for part in parts {
            if create {
                let path = dir.path().join(part);
                if let Err(e) = fs::DirBuilder::new().mode(0o700).create(path)
                    && e.kind() != std::io::ErrorKind::AlreadyExists
                {
                    return Err(e.into());
                }
            }
            dir = dir.child(part)?;
        }
        Ok((dir, leaf))
    }

    pub fn mark(&self, token: &str) -> Result<()> {
        let path = self.path().join(MARKER);
        match File::options()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
        {
            Ok(mut file) => {
                file.write_all(token.as_bytes())?;
                file.sync_all()?;
                self.0.sync_all()?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
            Err(e) => return Err(e.into()),
        }
        self.verify(token)
    }

    pub fn verify(&self, token: &str) -> Result<()> {
        let file = regular(&self.path().join(MARKER)).context("folder marker unavailable")?;
        let mut buf = Vec::new();
        file.take(token.len() as u64 + 1).read_to_end(&mut buf)?;
        ensure!(buf == token.as_bytes(), "wrong folder marker");
        Ok(())
    }
}

pub(super) fn regular(path: &Path) -> Result<File> {
    let file = File::options()
        .read(true)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32)
        .open(path)?;
    ensure!(file.metadata()?.is_file(), "expected regular file");
    Ok(file)
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub(super) struct Stamp {
    pub dev: u64,
    pub inode: u64,
    pub size: u64,
    pub mtime: i64,
    pub mode: u32,
}

impl From<&fs::Metadata> for Stamp {
    fn from(m: &fs::Metadata) -> Self {
        Self {
            dev: m.dev(),
            inode: m.ino(),
            size: m.len(),
            mtime: m
                .mtime()
                .saturating_mul(1_000_000_000)
                .saturating_add(m.mtime_nsec()),
            mode: m.mode(),
        }
    }
}
