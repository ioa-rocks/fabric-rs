use super::*;
use anyhow::bail;
use std::path::Path;

fn members() -> [String; 3] {
    ["a", "b", "c"].map(str::to_owned)
}

fn project(tx: &Transaction<'_>, slot: i64, bytes: &[u8]) -> Result<()> {
    tx.execute(
        "INSERT INTO items VALUES(?1,?2)",
        rusqlite::params![slot, bytes],
    )?;
    ensure!(bytes != b"invalid", "projection failed");
    Ok(())
}

fn new(db: Connection, name: &str) -> Result<Replica> {
    db.execute_batch(
        "PRAGMA journal_mode=WAL; CREATE TABLE items(slot INTEGER PRIMARY KEY,value BLOB UNIQUE)",
    )?;
    Replica::create(db, "circle/board", "v1", members(), name, project)
}

fn restart(path: &Path, name: &str) -> Result<Replica> {
    Replica::resume(
        Connection::open(path)?,
        "circle/board",
        "v1",
        members(),
        name,
        project,
    )
}

struct Link<'a> {
    from: &'a str,
    other: &'a mut Replica,
    lose_vote_reply: bool,
}

impl Transport for Link<'_> {
    async fn call(&mut self, peer: &str, request: Request) -> Result<Option<Reply>> {
        if self.other.members[self.other.local] != peer {
            return Ok(None);
        }
        let reply = self.other.receive(self.from, request)?;
        if self.lose_vote_reply && matches!(reply.0, Response::Accepted) {
            bail!("response lost after durable vote");
        }
        Ok(Some(reply))
    }
}

#[tokio::test]
async fn interrupted_decision_recovers_before_retry_across_every_rotation() -> Result<()> {
    let order = |i: usize| std::array::from_fn(|offset| members()[(i + offset) % 3].clone());
    if let Some(dir) = std::env::var_os("ORDERED_CRASH_CHILD") {
        let [a, b, _] = order(std::env::var("ORDERED_START")?.parse()?);
        let path = |name: &str| Path::new(&dir).join(name);
        let mut first = new(Connection::open(path(&a))?, &a)?;
        let mut second = new(Connection::open(path(&b))?, &b)?;
        let mut link = Link {
            from: &a,
            other: &mut second,
            lose_vote_reply: true,
        };
        let err = first
            .execute(&mut link, |_| Ok(Some(b"pending".to_vec())))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("response lost"));
        assert_eq!(first.checkpoint()?.revision, 0);
        assert_eq!(second.checkpoint()?.revision, 0);
        // Both databases still open. Skip destructors and WAL checkpoint.
        std::process::exit(73);
    }
    for i in 0..3 {
        let dir = tempfile::tempdir()?;
        let [a, b, c] = order(i);
        let path = |name: &str| dir.path().join(name);
        let status = std::process::Command::new(std::env::current_exe()?)
            .arg("interrupted_decision_recovers_before_retry_across_every_rotation")
            .env("ORDERED_CRASH_CHILD", dir.path())
            .env("ORDERED_START", i.to_string())
            .status()?;
        assert_eq!(status.code(), Some(73));
        let mut last = new(Connection::open_in_memory()?, &c)?;
        // The voter with no prior knowledge drives recovery with only B.
        let mut second = restart(&path(&b), &b)?;
        let mut pair = Link {
            from: &c,
            other: &mut second,
            lose_vote_reply: false,
        };
        let done = last
            .execute(&mut pair, |db| {
                let value: Vec<u8> =
                    db.query_row("SELECT value FROM items WHERE slot=1", [], |r| r.get(0))?;
                assert_eq!(value, b"pending");
                Ok(Some(b"next".to_vec()))
            })
            .await?;
        assert_eq!(done.revision, 2);
        assert_eq!(second.checkpoint()?, done);
        let mut first = restart(&path(&a), &a)?;
        let mut pair = Link {
            from: &a,
            other: &mut last,
            lose_vote_reply: false,
        };
        assert_eq!(first.execute(&mut pair, |_| Ok(None)).await?, done);
    }
    Ok(())
}

#[test]
fn pins_and_persisted_promises_reject_replacement_and_delayed_votes() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("b");
    assert!(restart(&path, "b").is_err());
    let mut b = new(Connection::open(&path)?, "b")?;
    let base = b.checkpoint()?;
    let group = b.group;
    let request = |action| Request {
        group,
        base,
        action,
    };
    assert!(b.receive("unknown", request(Action::Prepare(3))).is_err());
    assert!(b.receive("c", request(Action::Prepare(3))).is_err());
    assert!(
        b.receive(
            "a",
            Request {
                group: [0; 32],
                ..request(Action::Prepare(3))
            }
        )
        .is_err()
    );
    let vote = |n, value: u8| {
        request(Action::Accept(Vote {
            ballot: n,
            value: vec![value],
        }))
    };
    b.receive("a", request(Action::Prepare(3)))?;
    b.receive("a", vote(3, 1))?;
    assert!(b.receive("a", vote(3, 2)).is_err());
    b.receive("c", request(Action::Prepare(5)))?;
    drop(b);
    assert!(restart(&path, "a").is_err());
    assert!(
        Replica::resume(
            Connection::open(&path)?,
            "circle/board",
            "v2",
            members(),
            "b",
            project
        )
        .is_err()
    );
    let mut b = restart(&path, "b")?;
    assert!(matches!(
        b.receive("a", vote(3, 1))?.0,
        Response::Preempted(5)
    ));
    assert!(matches!(
        b.receive("c", request(Action::Prepare(5)))?.0,
        Response::Promise(Some(Vote { ballot: 3, .. }))
    ));
    Ok(())
}

#[tokio::test]
async fn split_votes_recover_highest_ballot() -> Result<()> {
    // A got only its own vote. B and C then chose a different value.
    let mut a = new(Connection::open_in_memory()?, "a")?;
    let mut b = new(Connection::open_in_memory()?, "b")?;
    let mut c = new(Connection::open_in_memory()?, "c")?;
    let base = a.checkpoint()?;
    a.apply(base, Action::Prepare(3))?;
    a.apply(
        base,
        Action::Accept(Vote {
            ballot: 3,
            value: b"old".to_vec(),
        }),
    )?;
    let mut link = Link {
        from: "b",
        other: &mut c,
        lose_vote_reply: true,
    };
    assert!(
        b.execute(&mut link, |_| Ok(Some(b"chosen".to_vec())))
            .await
            .is_err()
    );
    drop(b);
    let mut link = Link {
        from: "a",
        other: &mut c,
        lose_vote_reply: false,
    };
    a.execute(&mut link, |_| Ok(None)).await?;
    assert_eq!(a.following(base)?, b"chosen");
    assert_eq!(a.checkpoint()?, c.checkpoint()?);
    Ok(())
}

#[test]
fn failed_projection_rolls_back_both_tables() -> Result<()> {
    let mut b = new(Connection::open_in_memory()?, "b")?;
    let base = b.checkpoint()?;
    assert!(b.apply(base, Action::Learn(b"invalid".to_vec())).is_err());
    assert_eq!(b.checkpoint()?, base);
    assert_eq!(
        b.db.query_row("SELECT count(*) FROM items", [], |r| r.get::<_, i64>(0))?,
        0
    );
    Ok(())
}

#[tokio::test]
async fn long_catch_up_makes_progress_without_serving_a_stale_read() -> Result<()> {
    let mut a = new(Connection::open_in_memory()?, "a")?;
    let mut b = new(Connection::open_in_memory()?, "b")?;
    let mut c = new(Connection::open_in_memory()?, "c")?;
    let mut link = Link {
        from: "a",
        other: &mut b,
        lose_vote_reply: false,
    };
    for i in 0..80u8 {
        a.execute(&mut link, |_| Ok(Some(vec![i]))).await?;
    }
    drop(a);
    let mut pair = Link {
        from: "c",
        other: &mut b,
        lose_vote_reply: false,
    };
    let err = c
        .execute(&mut pair, |_| panic!("answered before reaching the head"))
        .await
        .unwrap_err();
    assert!(matches!(
        err.downcast_ref::<Retry>(),
        Some(Retry::RecoveryLimit)
    ));
    assert_eq!(c.checkpoint()?.revision, 64);
    let done = c.execute(&mut pair, |_| Ok(None)).await?;
    assert_eq!(done.revision, 80);
    assert_eq!(done, b.checkpoint()?);
    Ok(())
}
