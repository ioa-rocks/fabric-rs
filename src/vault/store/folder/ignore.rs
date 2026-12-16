//! Apply directory rules to ancestors on both import and export.
use crate::vault::bucket::Policy;
use anyhow::Result;
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use std::collections::BTreeSet;

pub(super) struct Filter {
    all: GlobSet,
    dirs: GlobSet,
    pub excluded: BTreeSet<String>,
    pub links: bool,
    pub repos: bool,
    pub ignored: usize,
}

impl Filter {
    pub fn new(policy: &Policy) -> Result<Self> {
        let mut all = GlobSetBuilder::new();
        let mut dirs = GlobSetBuilder::new();
        let defaults = [
            super::disk::MARKER,
            ".vault-stage-*/",
            "node_modules/",
            ".venv/",
            "__pycache__/",
            ".DS_Store",
            "Thumbs.db",
        ];
        for rule in defaults
            .into_iter()
            .chain(policy.ignore.iter().map(String::as_str))
        {
            let rule = rule.trim();
            if rule.is_empty() || rule.starts_with('#') {
                continue;
            }
            let pattern = rule.trim_end_matches('/');
            let pattern = if pattern.contains('/') {
                pattern.trim_start_matches('/').to_string()
            } else {
                format!("**/{pattern}")
            };
            let set = if rule.ends_with('/') {
                &mut dirs
            } else {
                &mut all
            };
            set.add(GlobBuilder::new(&pattern).literal_separator(true).build()?);
        }
        Ok(Self {
            all: all.build()?,
            dirs: dirs.build()?,
            excluded: Default::default(),
            links: policy.symlinks != "ignore",
            repos: policy.nested_repos == "sync",
            ignored: 0,
        })
    }

    pub fn skip(&self, name: &str, kind: &str) -> bool {
        if kind == "symlink" && !self.links {
            return true;
        }
        let directory = |p: &str| self.excluded.contains(p) || self.dirs.is_match(p);
        self.all.is_match(name)
            || (kind == "dir" && directory(name))
            || name
                .match_indices('/')
                .any(|(i, _)| self.all.is_match(&name[..i]) || directory(&name[..i]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rules_cover_parents_and_respect_root_and_directory_only() -> Result<()> {
        let f = Filter::new(&Policy {
            ignore: vec![" /tmp/ ".into(), "**/cache/*.bin".into(), "*.log".into()],
            ..Default::default()
        })?;
        for name in [
            "tmp/a",
            "cache/a.bin",
            "a/cache/a.bin",
            "d/e.log",
            "d/.venv/f",
            ".vault-folder",
        ] {
            assert!(f.skip(name, "file"), "{name}")
        }
        for name in ["tmp", "d/tmp/a", "cache/d/a.bin", "log"] {
            assert!(!f.skip(name, "file"), "{name}")
        }
        Ok(())
    }
}
