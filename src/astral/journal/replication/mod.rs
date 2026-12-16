//! A disposable projection into the real journal schema. Synthetic
//! mutations stand in for already authorized operations. No ambient
//! access to a production journal or grant issuer.
mod link;
mod ordered;

use super::Journal;
use anyhow::{Result, ensure};
use fabric_client::BoardPost;
use fabric_replica::{Feed, Scope};
use libp2p::{PeerId, identity::Keypair};
use rusqlite::{Transaction, params};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Serialize, Deserialize)]
enum Change {
    Post(BoardPost),
    Cursor {
        reader: String,
        after: i64,
    },
    Withdraw {
        grant: [u8; 32],
        parent: [u8; 32],
        expires: i64,
    },
}

fn project(tx: &Transaction<'_>, _: i64, payload: &[u8]) -> Result<()> {
    match serde_json::from_slice(payload)? {
        Change::Post(post) => {
            ensure!(
                tx.execute(
                    "UPDATE subjects SET last_seq=?1 WHERE id=1 AND last_seq+1=?1",
                    [post.seq]
                )? == 1,
                "bad board sequence"
            );
            tx.execute(
                "INSERT INTO events(subject,seq,id,body) VALUES(1,?1,?2,?3)",
                params![post.seq, post.id, serde_json::to_string(&post)?],
            )?;
        }
        Change::Cursor { reader, after } => {
            tx.execute("INSERT INTO cursors VALUES(1,?1,'timeline',?2)
                        ON CONFLICT(subject,principal,label) DO UPDATE SET seq=max(seq,excluded.seq)",
                       params![reader,after])?;
        }
        Change::Withdraw {
            grant,
            parent,
            expires,
        } => {
            tx.execute(
                "INSERT INTO withdrawn_publishers VALUES(1,?1,?2,?3)",
                params![grant, parent, expires],
            )?;
        }
    }
    Ok(())
}

fn fixture(dir: &Path, key: &Keypair) -> Result<Journal> {
    let journal = Journal::open(&dir.join("journal.sqlite"), key.clone())?;
    journal.db.execute_batch("
            INSERT OR IGNORE INTO subjects(id,circle,name,delivery,accepts,created,touched,idle,capacity,spread)
                VALUES(1,'circle','subject:lab','board','[]',0,0,0,0,0);
            INSERT OR IGNORE INTO boards VALUES(1,'0123456789abcdef0123456789abcdef');")?;
    Ok(journal)
}

struct Board {
    journal: Journal,
    feed: Feed,
}

impl Board {
    fn id(&self) -> PeerId {
        self.journal.device.public().to_peer_id()
    }

    fn open(dir: &Path, key: &Keypair, writer: &str, mirror: &str) -> Result<Self> {
        let journal = fixture(dir, key)?;
        let scope = Scope {
            resource: "circle/subject:lab",
            incarnation: "0123456789abcdef0123456789abcdef",
            source: writer,
        };
        let feed = Feed::open(
            &journal.db,
            scope,
            &key.public().to_peer_id().to_string(),
            mirror,
            65536,
        )?;
        Ok(Self { journal, feed })
    }

    fn write(&mut self, change: Change) -> Result<()> {
        let tx = self.journal.db.transaction()?;
        let payload = serde_json::to_vec(&change)?;
        let checkpoint = self.feed.record(&tx, &payload)?;
        project(&tx, checkpoint.revision, &payload)?;
        tx.commit()?;
        Ok(())
    }

    fn counts(&self) -> Result<(i64, i64, i64)> {
        Ok(self.journal.db.query_row(
            "SELECT last_seq,
              (SELECT count(*) FROM withdrawn_publishers WHERE subject=1),
              (SELECT coalesce(max(seq),0) FROM cursors WHERE subject=1)
              FROM subjects WHERE id=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?)
    }
}

fn progress(writer: &Board, copy: &Board) -> Result<(i64, i64, i64)> {
    let a = writer.feed.status(&writer.journal.db)?;
    let b = copy.feed.status(&copy.journal.db)?;
    let confirmed = a.confirmed.unwrap().revision;
    println!(
        "posts={} local={} mirror={} confirmed={confirmed}",
        writer.counts()?.0,
        a.local.revision,
        b.local.revision
    );
    Ok((a.local.revision, b.local.revision, confirmed))
}

#[tokio::test]
async fn replication_over_libp2p_preserves_private_board_changes() -> Result<()> {
    let origin = Keypair::generate_ed25519();
    let destination = Keypair::generate_ed25519();
    let source = origin.public().to_peer_id().to_string();
    let mirror = destination.public().to_peer_id().to_string();
    let a = tempfile::tempdir()?;
    let b = tempfile::tempdir()?;
    let mut writer = Board::open(a.path(), &origin, &source, &mirror)?;
    let mut copy = Board::open(b.path(), &destination, &source, &mirror)?;
    writer
        .journal
        .db
        .execute_batch("INSERT INTO outbox VALUES('circle','subject:other','id','private','');")?;
    writer.write(Change::Post(BoardPost {
        seq: 1,
        author: "alice".into(),
        id: "post".into(),
        kind: "message".into(),
        source: "lab".into(),
        content: "opaque".into(),
        at: 1,
        payload_ref: String::new(),
        correlation_id: String::new(),
        reply_target: String::new(),
    }))?;
    link::exchange(&writer, &mut copy, false).await?;
    assert_eq!(progress(&writer, &copy)?, (1, 1, 1));
    writer.write(Change::Withdraw {
        grant: [1; 32],
        parent: [2; 32],
        expires: i64::MAX,
    })?;
    assert_eq!(writer.counts()?, (1, 1, 0));
    assert_eq!(copy.counts()?, (1, 0, 0));
    assert_eq!(progress(&writer, &copy)?, (2, 1, 1));
    let failure = link::exchange(&writer, &mut copy, true).await.unwrap_err();
    assert!(
        failure.to_string().contains("missing acknowledgment"),
        "{failure:#}"
    );
    drop((writer, copy));
    let mut writer = Board::open(a.path(), &origin, &source, &mirror)?;
    let mut copy = Board::open(b.path(), &destination, &source, &mirror)?;
    assert_eq!(progress(&writer, &copy)?, (2, 2, 1));
    assert_eq!(
        writer
            .feed
            .status(&writer.journal.db)?
            .last_error
            .as_deref(),
        Some("missing acknowledgment")
    );
    assert_eq!(copy.counts()?, (1, 1, 0));
    link::exchange(&writer, &mut copy, false).await?;
    assert_eq!(progress(&writer, &copy)?, (2, 2, 2));
    assert!(writer.feed.status(&writer.journal.db)?.last_error.is_none());
    writer.write(Change::Cursor {
        reader: "bob".into(),
        after: 1,
    })?;
    link::exchange(&writer, &mut copy, false).await?;
    assert_eq!(progress(&writer, &copy)?, (3, 3, 3));
    assert_eq!(copy.counts()?, (1, 1, 1));
    assert_eq!(
        copy.journal
            .db
            .query_row("SELECT count(*) FROM outbox", [], |r| r.get::<_, i64>(0))?,
        0
    );
    assert_eq!(
        writer.feed.status(&writer.journal.db)?.confirmed,
        Some(copy.feed.status(&copy.journal.db)?.local)
    );
    Ok(())
}
