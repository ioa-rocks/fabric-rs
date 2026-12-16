//! Exit without running SQLite or Rust destructors, then use new connections.
mod support;
use anyhow::{Result, bail};
use std::{
    path::Path,
    process::{Command, exit},
};
use support::{open, project};

fn interrupt(stage: &str, here: &str) {
    if stage == here {
        exit(73);
    }
}

fn child(dir: &Path, stage: &str) -> Result<()> {
    let (mut a, source) = open(dir, "writer", 4096)?;
    let (mut b, copy) = open(dir, "mirror", 4096)?;
    if source.status(&a)?.local.revision == 0 {
        let tx = a.transaction()?;
        for (revision, payload) in [(1, b"first".as_slice()), (2, b"second")] {
            project(&tx, revision, payload)?;
            interrupt(stage, "before recording");
            source.record(&tx, payload)?;
            interrupt(stage, "before writer commit");
        }
        tx.commit()?;
    }
    interrupt(stage, "after writer commit");
    let page = source.page(&a, "mirror", copy.status(&b)?.local)?;
    let ack = copy.receive(&mut b, "writer", &page, |tx, rev, payload| {
        interrupt(stage, "before projection");
        project(tx, rev, payload)?;
        if rev == 2 {
            interrupt(stage, "before mirror commit");
        }
        Ok(())
    })?;
    interrupt(stage, "after mirror commit");
    // A lost ACK must be recoverable, even if the next page is empty.
    assert!(page.is_empty());
    source.confirm(&a, "mirror", &page, ack)?;
    interrupt(stage, "after confirmation");
    bail!("unreached crash boundary")
}

#[test]
fn process_crash() -> Result<()> {
    if let Some(path) = std::env::var_os("REPLICA_TEST_CHILD_DIR") {
        return child(Path::new(&path), &std::env::var("REPLICA_TEST_STAGE")?);
    }
    let dir = tempfile::tempdir()?;
    for (stage, local, mirrored, confirmed) in [
        ("before recording", 0, 0, 0),
        ("before writer commit", 0, 0, 0),
        ("after writer commit", 2, 0, 0),
        ("before projection", 2, 0, 0),
        ("before mirror commit", 2, 0, 0),
        ("after mirror commit", 2, 2, 0),
        ("after confirmation", 2, 2, 2),
    ] {
        let status = Command::new(std::env::current_exe()?)
            .args(["--exact", "process_crash"])
            .env("REPLICA_TEST_CHILD_DIR", dir.path())
            .env("REPLICA_TEST_STAGE", stage)
            .stdout(std::process::Stdio::null())
            .status()?;
        assert_eq!(status.code(), Some(73), "{stage}");
        for (name, expected) in [("writer", local), ("mirror", mirrored)] {
            let (db, feed) = open(dir.path(), name, 4096)?;
            let state = feed.status(&db)?;
            assert_eq!(state.local.revision, expected);
            let count: i64 = db.query_row("SELECT count(*) FROM projection", [], |r| r.get(0))?;
            assert_eq!(count, expected);
            if name == "writer" {
                assert_eq!(state.confirmed.unwrap().revision, confirmed);
            }
        }
        println!("{stage}: local={local} mirror={mirrored} confirmed={confirmed}");
    }
    Ok(())
}
