//! Read-only service planning. Do not launch the node, acquire its device
//! lock, create Vault state or start a mount while enumerating paths.
use crate::state::State;
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OpenFlags};
use std::path::{Component, Path};

fn record(kind: &str, path: &Path) -> Result<String> {
    let value = path.to_str().context("non-UTF8 service path")?;
    ensure!(
        path.is_absolute()
            && !path.components().any(|part| part == Component::ParentDir)
            && !value.chars().any(char::is_control),
        "invalid service path {path:?}"
    );
    Ok(format!("{kind}\t{value}"))
}

pub fn paths(state: &Path, no_vault: bool) -> Result<Vec<String>> {
    let home = state.canonicalize()?;
    let mut paths = vec![];
    for circle in crate::circle::selection::held(&home)? {
        if !circle.retired {
            paths.extend(circle_paths(&circle.root, no_vault)?);
        }
    }
    Ok(paths)
}

fn circle_paths(state: &Path, no_vault: bool) -> Result<Vec<String>> {
    let node = state.join("node");
    let store = state.join("store");
    let (config, _) = State::open(&node)?;
    ensure!(
        state.join("identity.key").is_file() && node.join("device.key").is_file(),
        "expected an enrolled native workspace"
    );
    let mut rows = vec![record("input", &node)?, record("state", &store)?];
    let db = store.join("vault/vault.sqlite");
    if !no_vault && !config.no_vault && db.try_exists()? {
        let conn = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let mut query = conn.prepare(
            "SELECT 'root',path,bucket,0 FROM placement_roots
             UNION SELECT 'folder',dir,bucket,1 FROM folders
             UNION SELECT 'mount',dir,bucket,writable FROM mounts ORDER BY 1,2",
        )?;
        let mut paths = query.query([])?;
        while let Some(row) = paths.next()? {
            let kind: String = row.get(0)?;
            let path: String = row.get(1)?;
            let id: String = row.get(2)?;
            let writable: bool = row.get(3)?;
            let verb = if writable { "write" } else { "blob" };
            if config.participation.access(&id).permits(verb) {
                let entry = record(&kind, Path::new(&path))?;
                if rows.last() != Some(&entry) {
                    rows.push(entry);
                }
            }
        }
    }
    Ok(rows)
}
