use anyhow::Result;
use fabric_replica::{Feed, Scope};
use rusqlite::{Connection, Transaction, params};
use std::path::Path;

pub const SCOPE: Scope<'static> = Scope {
    resource: "lab/subject:project",
    incarnation: "first",
    source: "writer",
};

pub fn open(dir: &Path, local: &str, budget: i64) -> Result<(Connection, Feed)> {
    let path = dir.join(local);
    std::fs::create_dir_all(&path)?;
    let db = Connection::open(path.join("journal.sqlite"))?;
    db.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
        CREATE TABLE IF NOT EXISTS projection(rev INTEGER PRIMARY KEY, body BLOB NOT NULL);",
    )?;
    let feed = Feed::open(&db, SCOPE, local, "mirror", budget)?;
    Ok((db, feed))
}

pub fn project(tx: &Transaction<'_>, rev: i64, body: &[u8]) -> Result<()> {
    tx.execute("INSERT INTO projection VALUES(?1,?2)", params![rev, body])?;
    Ok(())
}
