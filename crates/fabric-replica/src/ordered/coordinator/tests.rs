use super::*;
use crate::ordered::{Response, Retry};

struct Link<'a> {
    from: &'a str,
    peer: &'a mut Coordinated,
    lose_vote: bool,
}

impl Transport for Link<'_> {
    async fn call(&mut self, peer: &str, request: Request) -> Result<Option<Reply>> {
        if peer != self.peer.0.members[self.peer.0.local] {
            return Ok(None);
        }
        let reply = self.peer.receive(self.from, request)?;
        Ok((!self.lose_vote || !matches!(reply.0, Response::Accepted)).then_some(reply))
    }
}

fn members() -> [String; 3] {
    ["a", "b", "c"].map(String::from)
}

fn project(tx: &Transaction<'_>, slot: i64, value: &[u8]) -> Result<()> {
    tx.execute("INSERT INTO posts VALUES(?1,?2)", params![slot, value])?;
    Ok(())
}

fn new(db: Connection, id: &str) -> Result<Coordinated> {
    db.execute_batch("CREATE TABLE posts(slot INTEGER PRIMARY KEY, body BLOB NOT NULL)")?;
    Coordinated::create(db, "lab", "1", members(), id, project)
}

#[tokio::test]
async fn a_missed_election_is_recovered_before_any_old_writer_plan() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("b");
    let mut a = new(Connection::open_in_memory()?, "a")?;
    let mut b = new(Connection::open(&path)?, "b")?;
    let mut c = new(Connection::open_in_memory()?, "c")?;
    let leader = Route { term: 1, voter: 0 };
    let successor = Route { term: 2, voter: 1 };
    let mut ab = Link {
        from: "a",
        peer: &mut b,
        lose_vote: false,
    };
    let denial = a
        .campaign_if(&mut ab, 0, |_| anyhow::bail!("denied"))
        .await
        .unwrap_err();
    assert_eq!(denial.to_string(), "denied");
    assert_eq!(a.hint()?.term, 0);
    assert_eq!(ab.peer.hint()?.term, 0);
    assert_eq!(a.campaign(&mut ab, 0).await?, leader);

    // B and C choose B. The second vote is durable, but neither projects.
    let mut bc = Link {
        from: "b",
        peer: &mut c,
        lose_vote: true,
    };
    let err = b.campaign(&mut bc, 1).await.unwrap_err();
    assert!(matches!(
        err.downcast_ref::<Retry>(),
        Some(Retry::Uncertain)
    ));
    assert_eq!(b.hint()?, leader);
    assert_eq!(c.hint()?, leader);
    drop(b);
    let mut ac = Link {
        from: "a",
        peer: &mut c,
        lose_vote: false,
    };
    assert_eq!(
        a.submit(&mut ac, |_| panic!("stale writer planned"))
            .await?,
        Submission::Redirect(successor)
    );
    assert_eq!(a.hint()?, successor);
    assert_eq!(c.hint()?, successor);

    // A delayed campaign based on term 1 cannot install C. B resumes from
    // its durable but undecided local vote and discovers its own election.
    let mut ca = Link {
        from: "c",
        peer: &mut a,
        lose_vote: false,
    };
    assert_eq!(c.campaign(&mut ca, 1).await?, successor);
    assert!(
        Replica::resume(
            Connection::open(&path)?,
            "lab",
            "1",
            members(),
            "b",
            project
        )
        .is_err()
    );
    let mut b = Coordinated::resume(
        Connection::open(&path)?,
        "lab",
        "1",
        members(),
        "b",
        project,
    )?;
    let mut ba = Link {
        from: "b",
        peer: &mut a,
        lose_vote: false,
    };
    assert_eq!(b.campaign(&mut ba, 1).await?, successor);
    let result = b.submit(&mut ba, |_| Ok(Some(b"new".to_vec()))).await?;
    let Submission::Applied(point) = result else {
        bail!("wrong coordinator")
    };
    assert_eq!(point.revision, 3);
    for node in [&a, &b] {
        let post: (i64, Vec<u8>) =
            node.local_view()
                .query_row("SELECT slot,body FROM posts", [], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })?;
        assert_eq!(post, (3, b"new".to_vec()));
    }
    Ok(())
}

#[tokio::test]
async fn isolated_voter_cannot_install_itself_or_act_on_a_cached_term() -> Result<()> {
    let mut a = new(Connection::open_in_memory()?, "a")?;
    let mut b = new(Connection::open_in_memory()?, "b")?;
    struct Offline;
    impl Transport for Offline {
        async fn call(&mut self, _: &str, _: Request) -> Result<Option<Reply>> {
            Ok(None)
        }
    }
    let err = a.campaign(&mut Offline, 0).await.unwrap_err();
    assert!(matches!(
        err.downcast_ref::<Retry>(),
        Some(Retry::NoMajority)
    ));
    assert_eq!(a.hint()?, Route::default());
    let mut ab = Link {
        from: "a",
        peer: &mut b,
        lose_vote: false,
    };
    assert_eq!(a.campaign(&mut ab, 0).await?, Route { term: 1, voter: 0 });
    let err = a
        .submit(&mut Offline, |_| panic!("read with no quorum"))
        .await
        .unwrap_err();
    assert!(matches!(
        err.downcast_ref::<Retry>(),
        Some(Retry::NoMajority)
    ));
    assert_eq!(
        b.submit(&mut Offline, |_| panic!("follower planned"))
            .await?,
        Submission::Redirect(a.hint()?)
    );
    Ok(())
}

#[tokio::test]
async fn competing_replacements_cannot_both_win_from_the_same_term() -> Result<()> {
    use std::cell::RefCell;

    // B and C cannot reach each other, but both can reach A. Suspend
    // every call so promises, acceptances and replies can interleave.
    struct ThroughA<'a> {
        from: &'a str,
        a: &'a RefCell<Coordinated>,
    }
    impl Transport for ThroughA<'_> {
        async fn call(&mut self, peer: &str, request: Request) -> Result<Option<Reply>> {
            if peer != "a" {
                return Ok(None);
            }
            tokio::task::yield_now().await;
            let reply = self.a.borrow_mut().receive(self.from, request)?;
            tokio::task::yield_now().await;
            Ok(Some(reply))
        }
    }
    let mut a = new(Connection::open_in_memory()?, "a")?;
    let mut b = new(Connection::open_in_memory()?, "b")?;
    let mut c = new(Connection::open_in_memory()?, "c")?;
    let mut ab = Link {
        from: "a",
        peer: &mut b,
        lose_vote: false,
    };
    let first = a.campaign(&mut ab, 0).await?;
    let mut catch_up = Link {
        from: "c",
        peer: &mut a,
        lose_vote: false,
    };
    assert_eq!(c.campaign(&mut catch_up, 0).await?, first);
    assert_eq!(b.hint()?, first);
    let a = RefCell::new(a);
    let mut ba = ThroughA { from: "b", a: &a };
    let mut ca = ThroughA { from: "c", a: &a };
    let (left, right) = tokio::join!(
        b.campaign(&mut ba, first.term),
        c.campaign(&mut ca, first.term)
    );
    let winner = a.borrow().hint()?;
    assert_eq!(winner.term, 2);
    assert!(matches!(winner.voter, 1 | 2));
    for outcome in [left, right] {
        match outcome {
            Ok(route) => assert_eq!(route, winner),
            Err(e) => assert!(e.is::<Retry>(), "{e:#}"),
        }
    }
    // Replaying either campaign with its original condition is harmless.
    assert_eq!(b.campaign(&mut ba, first.term).await?, winner);
    assert_eq!(c.campaign(&mut ca, first.term).await?, winner);
    assert_eq!(a.borrow().0.checkpoint()?.revision, 2);
    Ok(())
}
