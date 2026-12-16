//! One device key, one home circle and zero or more local circle labels.
//! A secondary directory becomes visible only when its node is installed.
use super::{files, label};
use crate::state::{State, lock_device};
use anyhow::{Context, Result, ensure};
use clap::Args;
use std::{
    collections::HashSet,
    fs::{self, File},
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Path, PathBuf},
};

#[derive(Args)]
pub struct Selection {
    /// Native device workspace.
    #[arg(long, global = true)]
    state: Option<PathBuf>,
    /// Select a local circle label. Omit for the home circle.
    #[arg(long, global = true)]
    in_circle: Option<String>,
}

pub(crate) struct Held {
    pub label: String,
    pub root: PathBuf,
    pub did: String,
    pub retired: bool,
    pub(crate) tun_slot: Option<u16>,
}

fn directory(path: &Path) -> Result<()> {
    ensure!(
        path.symlink_metadata()?.is_dir(),
        "invalid circle directory"
    );
    Ok(())
}

fn same_key(home: &Path, key: &Path) -> Result<()> {
    let expected = home.join("node/device.key").metadata()?;
    let actual = key.symlink_metadata()?;
    ensure!(
        actual.is_file() && actual.dev() == expected.dev() && actual.ino() == expected.ino(),
        "circle must use the home device key"
    );
    Ok(())
}

fn check_label(name: &str) -> Result<()> {
    label(name)?;
    ensure!(name != "home", "home is reserved for the primary circle");
    Ok(())
}

pub(crate) fn held(home: &Path) -> Result<Vec<Held>> {
    let (config, _) = State::open(&home.join("node"))?;
    let mut seen = HashSet::from([config.namespace_did.clone()]);
    let mut circles = vec![Held {
        label: "home".into(),
        root: home.to_owned(),
        did: config.namespace_did,
        retired: false,
        tun_slot: config.participation.tun_slot,
    }];
    let dir = home.join("circles");
    if !dir.try_exists()? {
        return Ok(circles);
    }
    directory(&dir)?;
    for entry in fs::read_dir(&dir)? {
        let root = entry?.path();
        directory(&root)?;
        let node = root.join("node");
        if !node.try_exists()? {
            continue;
        }
        directory(&node)?;
        let name = root
            .file_name()
            .and_then(|n| n.to_str())
            .context("invalid circle label")?;
        check_label(name)?;
        same_key(home, &node.join("device.key"))?;
        let (state, _) = State::open(&node)?;
        ensure!(
            seen.insert(state.namespace_did.clone()),
            "duplicate circle DID"
        );
        circles.push(Held {
            label: name.to_owned(),
            root,
            did: state.namespace_did,
            tun_slot: state.participation.tun_slot,
            retired: node.join("retired").try_exists()?,
        });
    }
    circles[1..].sort_by(|a, b| a.label.cmp(&b.label));
    Ok(circles)
}

impl Selection {
    // Called under the workspace lock. Keep the same name across additions,
    // restarts and retirement so a firewall rule never moves to another circle.
    pub(super) fn configure_link(&self, state: &mut State) -> Result<()> {
        if self.secondary() && state.tun == "on" && state.participation.tun_slot.is_none() {
            let used: HashSet<_> = held(self.home()?)?
                .into_iter()
                .filter_map(|item| item.tun_slot)
                .collect();
            let slot = (1..=u16::MAX)
                .find(|n| !used.contains(n))
                .context("no free TUN slots")?;
            state.participation.tun_slot = Some(slot);
        }
        crate::overlay::Link::configured(state, self.in_circle.as_deref())?;
        Ok(())
    }

    pub(crate) fn absent(&self) -> bool {
        self.state.is_none() && self.in_circle.is_none()
    }

    pub(super) fn home(&self) -> Result<&Path> {
        self.state.as_deref().context("--state is required")
    }

    pub fn root(&self) -> Result<PathBuf> {
        let home = self.home()?;
        let Some(name) = &self.in_circle else {
            return Ok(home.to_owned());
        };
        check_label(name)?;
        let root = home.join("circles").join(name);
        directory(&home.join("circles"))?;
        directory(&root)?;
        directory(&root.join("node"))?;
        same_key(home, &root.join("identity.key"))?;
        same_key(home, &root.join("node/device.key"))?;
        Ok(root)
    }

    pub(super) fn secondary(&self) -> bool {
        self.in_circle.is_some()
    }

    pub(super) fn enroll(&self, expected: Option<&str>, create: bool) -> Result<files::Workspace> {
        let home = self.home()?;
        let Some(name) = &self.in_circle else {
            return files::Workspace::open(home, create);
        };
        check_label(name)?;
        let parent = home.join("circles");
        let root = parent.join(name);
        // Serialize creation of the shared identity link. The normal
        // per-directory workspace lock protects the installation itself.
        let guard = File::open(home)?;
        guard
            .try_lock()
            .context("another circle operation is in progress")?;
        for circle in held(home)? {
            if let Some(did) = expected {
                ensure!(
                    circle.did != did || circle.label == *name,
                    "circle DID already assigned to another label"
                );
                ensure!(
                    circle.label != *name || circle.did == did,
                    "label already assigned to another circle"
                );
            }
        }
        for dir in [&parent, &root] {
            if !dir.try_exists()? {
                fs::DirBuilder::new().mode(0o700).create(dir)?;
                File::open(dir.parent().unwrap())?.sync_all()?;
            }
            directory(dir)?;
        }
        let key = root.join("identity.key");
        if !key.try_exists()? {
            ensure!(
                fs::read_dir(&root)?.next().is_none(),
                "expected an empty secondary workspace"
            );
            fs::hard_link(home.join("node/device.key"), &key)?;
            File::open(&root)?.sync_all()?;
        }
        same_key(home, &key)?;
        let mut workspace = files::Workspace::open(&root, false)?;
        workspace.home = Some(home.to_owned());
        Ok(workspace)
    }

    pub(super) fn list(&self) -> Result<()> {
        ensure!(!self.secondary(), "held lists the entire device");
        for item in held(self.home()?)? {
            let state = if item.retired { "retired" } else { "enabled" };
            println!("{} {} {state}", item.label, item.did);
        }
        Ok(())
    }

    pub(super) fn retire(&self, retire: bool) -> Result<()> {
        ensure!(
            self.secondary(),
            "select a secondary circle with --in-circle"
        );
        let root = self.root()?;
        let _device = lock_device(&self.home()?.join("node")).context("stop the node first")?;
        let node = root.join("node");
        let path = node.join("retired");
        if retire {
            files::write(&path, b"retired\n", false)?;
        } else {
            fs::remove_file(path)?;
            File::open(node)?.sync_all()?;
        }
        Ok(())
    }
}
