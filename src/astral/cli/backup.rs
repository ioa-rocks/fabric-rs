//! A local operator snapshot of one complete Astral database. No socket,
//! worker credential, daemon pause, or per-board export is involved.
use anyhow::{Context, Result, ensure};
use rusqlite::{
    Connection, OpenFlags,
    backup::{Backup, StepResult},
};
use std::{fs::File, path::Path};

pub(super) fn snapshot(root: &Path, output: &Path) -> Result<()> {
    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let journal = root.join("store/astral");
    ensure!(
        !parent.canonicalize()?.starts_with(journal.canonicalize()?),
        "choose a backup location outside the Astral directory"
    );
    ensure!(!output.try_exists()?, "backup destination already exists");
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut path = output.as_os_str().to_owned();
        path.push(suffix);
        ensure!(
            !Path::new(&path).try_exists()?,
            "backup destination has SQLite sidecars"
        );
    }

    // Isolate any temporary sidecars. Publish just the checked, closed
    // database, with 0600 permissions, without replacing an existing file.
    let scratch = tempfile::tempdir_in(parent)?;
    let file = tempfile::NamedTempFile::new_in(scratch.path())?;
    let mut copy = Connection::open(file.path())?;
    {
        let source = Connection::open_with_flags(
            journal.join("journal.sqlite"),
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        // A single step pins a consistent read in WAL mode even under
        // sustained writes. Return busy to the operator instead of spinning.
        let backup = Backup::new(&source, &mut copy)?;
        ensure!(
            matches!(backup.step(-1)?, StepResult::Done),
            "journal busy, retry backup"
        );
    }
    let mode: String = copy.query_row("PRAGMA journal_mode=DELETE", [], |r| r.get(0))?;
    ensure!(mode == "delete", "snapshot still requires a WAL");
    let check: String = copy.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
    ensure!(check == "ok", "snapshot integrity check failed");
    ensure!(
        copy.prepare("PRAGMA foreign_key_check")?
            .query([])?
            .next()?
            .is_none(),
        "snapshot foreign key check failed"
    );
    let boards: i64 = copy.query_row("SELECT count(*) FROM boards", [], |r| r.get(0))?;
    copy.close().map_err(|(_, e)| e)?;
    file.as_file().sync_all()?;
    file.persist_noclobber(output)
        .context("publishing Astral backup")?;
    File::open(parent)?.sync_all()?;
    println!(
        "{}",
        serde_json::json!({"boards": boards, "integrity": "ok"})
    );
    Ok(())
}
