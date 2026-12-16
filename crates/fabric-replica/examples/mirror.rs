//! A manual two-directory exercise. Each invocation opens fresh connections.
//! Only init creates files. Use synthetic data in the generated directory.
use anyhow::{Result, bail, ensure};
use fabric_replica::{Feed, Page, Scope};
use rusqlite::{Connection, OpenFlags, params};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

const SCOPE: Scope<'static> = Scope {
    resource: "example/notes",
    incarnation: "v1",
    source: "writer",
};

fn open(dir: &Path, name: &str, create: bool) -> Result<(Connection, Feed)> {
    let path = dir.join(name);
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let db = if create {
        std::fs::create_dir(&path)?;
        Connection::open_with_flags(
            path.join("lab.sqlite"),
            flags | OpenFlags::SQLITE_OPEN_CREATE,
        )?
    } else {
        Connection::open_with_flags(path.join("lab.sqlite"), flags)?
    };
    if create {
        db.execute_batch(
            "PRAGMA journal_mode=WAL;
          CREATE TABLE notes(position INTEGER PRIMARY KEY, body TEXT NOT NULL);",
        )?;
    } else {
        db.prepare("SELECT position,body FROM notes LIMIT 0")?;
    }
    db.execute_batch("PRAGMA synchronous=FULL")?;
    let feed = Feed::open(&db, SCOPE, name, "mirror", 1024 * 1024)?;
    Ok((db, feed))
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args == ["init"] {
        let dir = tempfile::Builder::new()
            .prefix("fabric-replica-")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()?;
        open(dir.path(), "writer", true)?;
        open(dir.path(), "mirror", true)?;
        println!("{}", dir.keep().display());
        return Ok(());
    }
    let [path, action, rest @ ..] = args.as_slice() else {
        bail!("use init, or DIR append TEXT | pull [--lose-ack] | status")
    };
    let dir = Path::new(path);
    let (mut a, writer) = open(dir, "writer", false)?;
    match (action.as_str(), rest) {
        ("append", [text]) => {
            let tx = a.transaction()?;
            let point = writer.record(&tx, text.as_bytes())?;
            tx.execute(
                "INSERT INTO notes VALUES(?1,?2)",
                params![point.revision, text],
            )?;
            tx.commit()?;
            println!("Local commit {}", point.revision);
        }
        ("pull", []) | ("pull", [_]) => {
            ensure!(
                rest.is_empty() || rest == ["--lose-ack"],
                "unknown pull option"
            );
            let (mut b, mirror) = open(dir, "mirror", false)?;
            let page = writer.page(&a, "mirror", mirror.status(&b)?.local)?;
            let received = Page::decode(&page.encode())?;
            let ack = mirror.receive(&mut b, "writer", &received, |tx, revision, body| {
                tx.execute(
                    "INSERT INTO notes VALUES(?1,?2)",
                    params![revision, std::str::from_utf8(body)?],
                )?;
                Ok(())
            })?;
            if rest.is_empty() {
                writer.confirm(&a, "mirror", &page, ack)?;
                println!("Confirmed through {}", ack.revision);
            } else {
                writer.report_failure(&a, "simulated lost acknowledgment")?;
                println!(
                    "Mirror committed through {}. Dropping acknowledgment.",
                    ack.revision
                );
            }
        }
        ("status", []) => {
            let (b, mirror) = open(dir, "mirror", false)?;
            let status = writer.status(&a)?;
            let confirmed = status.confirmed.unwrap().revision;
            let local = writer.audit(&a)?.revision;
            let saved = mirror.audit(&b)?.revision;
            println!("local={local} mirror={saved} confirmed={confirmed}");
            for (name, db, feed) in [("writer", a, writer), ("mirror", b, mirror)] {
                let state = feed.status(&db)?;
                println!(
                    "{name}  log={}/{} bytes  error={}",
                    state.used,
                    state.budget,
                    state.last_error.as_deref().unwrap_or("none")
                );
                let mut stmt = db.prepare("SELECT position, body FROM notes ORDER BY position")?;
                let mut rows = stmt.query([])?;
                while let Some(row) = rows.next()? {
                    println!(
                        "  {}  {:?}",
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?
                    );
                }
            }
        }
        _ => bail!("expected append TEXT, status or pull [--lose-ack]"),
    }
    Ok(())
}
