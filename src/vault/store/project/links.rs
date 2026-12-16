//! Resolve against the planned tree without following anything on disk.
//! Checking each target in isolation misses escapes through other links.
use crate::vault::object::tree::Tree;
use anyhow::{Result, ensure};
use std::collections::VecDeque;

pub(in crate::vault::store) fn validate(tree: &Tree<'_>) -> Result<()> {
    for (name, entry) in tree {
        if entry.revision.kind != "symlink" {
            continue;
        }
        validate_one(tree, name)?;
    }
    Ok(())
}

pub(in crate::vault::store) fn validate_one(tree: &Tree<'_>, name: &str) -> Result<()> {
    let mut todo: VecDeque<_> = name.split('/').collect();
    let mut stack = vec![];
    let mut links = 0;
    while let Some(part) = todo.pop_front() {
        match part {
            "" | "." => continue,
            ".." => {
                ensure!(stack.pop().is_some(), "link escapes projection: {name}");
                continue;
            }
            _ => stack.push(part),
        }
        if let Some(next) = tree.get(&stack.join("/"))
            && next.revision.kind == "symlink"
        {
            links += 1;
            ensure!(links <= 40, "cyclic or deep symlink: {name}");
            let target = &next.revision.target;
            ensure!(
                !target.is_empty() && !target.starts_with('/') && !target.contains('\0'),
                "invalid symlink: {name}"
            );
            stack.pop();
            for part in target.rsplit('/') {
                todo.push_front(part);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::object::{Object, Revision, tree::render};

    #[test]
    fn links_cannot_escape_by_chaining_or_looping() -> Result<()> {
        let link = |name: &str, target: &str| {
            Object::new(
                name.into(),
                Revision {
                    kind: "symlink".into(),
                    target: target.into(),
                    ..Default::default()
                },
                "a",
                1,
            )
        };
        let mut objects = vec![link("d/up", "..")?, link("d/file", "../file")?];
        validate(&render(&objects)?)?;
        for bad in ["/outside", "../../outside", "up/../other", "loop"] {
            objects.push(link("d/loop", bad)?);
            assert!(validate(&render(&objects)?).is_err());
            objects.pop();
        }
        Ok(())
    }
}
