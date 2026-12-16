//! A single pinned test client submits synthetic authorized changes.
//! The three replicas use the Astral tables and real loopback Fabric nodes.
mod election;
mod wire;
use super::{Change, fixture, project};
use anyhow::{Result, ensure};
use fabric_client::BoardPost;
use fabric_replica::ordered::{Coordinated, Replica, Retry, Route, Submission};
use libp2p::{PeerId, identity::Keypair};
use rusqlite::{Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::{
    path::Path,
    sync::atomic::Ordering::SeqCst,
    time::{Duration, Instant},
};
use wire::{Endpoint, Link};

#[derive(Serialize, Deserialize)]
enum Command {
    Campaign(i64),
    Read,
    Append {
        key: u8,
        id: String,
        content: String,
    },
    Withdraw(u8),
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
enum Outcome {
    Current { revision: i64, posts: Vec<String> },
    Redirect(Route),
    Denied,
    Conflict,
    Unavailable,
}

fn plan(db: &Connection, cmd: Command, rejected: &mut Option<Outcome>) -> Result<Option<Vec<u8>>> {
    let withdrawn = |key| -> rusqlite::Result<bool> {
        db.query_row(
            "SELECT EXISTS(SELECT 1 FROM withdrawn_publishers WHERE grant_id=?1)",
            [[key; 32]],
            |r| r.get(0),
        )
    };
    let change = match cmd {
        Command::Campaign(_) => anyhow::bail!("election sent to application"),
        Command::Read => return Ok(None),
        Command::Withdraw(key) => {
            if withdrawn(key)? {
                return Ok(None);
            }
            Change::Withdraw {
                grant: [key; 32],
                parent: [0; 32],
                expires: i64::MAX,
            }
        }
        Command::Append { key, id, content } => {
            if withdrawn(key)? {
                *rejected = Some(Outcome::Denied);
                return Ok(None);
            }
            let existing: Option<String> = db
                .query_row(
                    "SELECT body FROM events WHERE subject=1 AND id=?1",
                    [&id],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(body) = existing {
                let prior: BoardPost = serde_json::from_str(&body)?;
                if prior.author != key.to_string() || prior.content != content {
                    *rejected = Some(Outcome::Conflict);
                }
                return Ok(None);
            }
            let seq: i64 = db.query_row("SELECT last_seq+1 FROM subjects WHERE id=1", [], |r| {
                r.get(0)
            })?;
            Change::Post(BoardPost {
                seq,
                id,
                content,
                author: key.to_string(),
                kind: "message".into(),
                at: 1,
                source: "lab".into(),
                payload_ref: String::new(),
                correlation_id: String::new(),
                reply_target: String::new(),
            })
        }
    };
    Ok(Some(serde_json::to_vec(&change)?))
}

enum Placement {
    Direct(Replica),
    Elected(Coordinated),
}

impl Placement {
    fn receive(
        &mut self,
        peer: &str,
        request: fabric_replica::ordered::Request,
    ) -> Result<fabric_replica::ordered::Reply> {
        match self {
            Self::Direct(node) => node.receive(peer, request),
            Self::Elected(node) => node.receive(peer, request),
        }
    }

    async fn execute(&mut self, net: &mut Link, cmd: Command) -> Result<Outcome> {
        match self.attempt(net, cmd).await {
            Err(e) if e.is::<Retry>() => Ok(Outcome::Unavailable),
            result => result,
        }
    }

    async fn attempt(&mut self, net: &mut Link, cmd: Command) -> Result<Outcome> {
        let mut rejected = None;
        let (db, checkpoint) = match self {
            Self::Direct(node) => {
                let point = node.execute(net, |db| plan(db, cmd, &mut rejected)).await?;
                (node.local_view(), point)
            }
            Self::Elected(node) => {
                if let Command::Campaign(term) = cmd {
                    return Ok(Outcome::Redirect(node.campaign(net, term).await?));
                }
                match node.submit(net, |db| plan(db, cmd, &mut rejected)).await? {
                    Submission::Applied(point) => (node.local_view(), point),
                    Submission::Redirect(hint) => return Ok(Outcome::Redirect(hint)),
                }
            }
        };
        if let Some(outcome) = rejected {
            return Ok(outcome);
        }
        let mut query = db.prepare("SELECT body FROM events WHERE subject=1 ORDER BY seq")?;
        let mut posts = Vec::new();
        for row in query.query_map([], |r| r.get::<_, String>(0))? {
            let post: BoardPost = serde_json::from_str(&row?)?;
            ensure!(post.seq == posts.len() as i64 + 1, "timeline gap");
            posts.push(post.content);
        }
        Ok(Outcome::Current {
            revision: checkpoint.revision,
            posts,
        })
    }
}

async fn host(
    dir: &Path,
    key: &Keypair,
    ids: [PeerId; 4],
    connect: &[&Endpoint],
    resume: bool,
) -> Result<Endpoint> {
    let db = fixture(dir, key)?.db;
    let [a, b, c, client] = ids;
    let open = if resume {
        Replica::resume
    } else {
        Replica::create
    };
    let replica = open(
        db,
        "circle/subject:lab",
        "0123456789abcdef0123456789abcdef",
        [a, b, c].map(|id| id.to_string()),
        &key.public().to_peer_id().to_string(),
        project,
    )?;
    Ok(Endpoint::start(
        key.clone(),
        &ids,
        connect,
        Some((Placement::Direct(replica), client)),
    )
    .await?
    .0)
}

fn post(key: u8, id: &str, text: &str) -> Command {
    Command::Append {
        key,
        id: id.into(),
        content: text.into(),
    }
}

fn current(revision: i64, posts: &[&str]) -> Outcome {
    Outcome::Current {
        revision,
        posts: posts.iter().map(|s| s.to_string()).collect(),
    }
}

#[tokio::test]
async fn ordered_board_survives_unplanned_writer_loss() -> Result<()> {
    for start in 0..3 {
        tokio::time::timeout(Duration::from_secs(30), trial(start)).await??;
    }
    Ok(())
}

async fn trial(start: usize) -> Result<()> {
    let keys: [Keypair; 4] = std::array::from_fn(|_| Keypair::generate_ed25519());
    let ids = keys.each_ref().map(|k| k.public().to_peer_id());
    // Rotate ballot ownership without changing the connection topology.
    let [a, b, c, _] = ids;
    let mut ids = ids;
    ids[..3].rotate_left(start);
    let first = tempfile::tempdir()?;
    let second = tempfile::tempdir()?;
    let third = tempfile::tempdir()?;
    let alice = host(first.path(), &keys[0], ids, &[], false).await?;
    let bob = host(second.path(), &keys[1], ids, &[&alice], false).await?;
    let carol = host(third.path(), &keys[2], ids, &[&alice, &bob], false).await?;
    let (client, mut net) =
        Endpoint::start(keys[3].clone(), &ids, &[&alice, &bob, &carol], None).await?;

    assert_eq!(
        net.request(&[a], &post(1, "one", "draft")).await?,
        Some((a, current(1, &["draft"])))
    );
    assert_eq!(
        net.request(&[a], &Command::Withdraw(1)).await?,
        Some((a, current(2, &["draft"])))
    );
    // Drop the task and database without a handoff, then try A first.
    alice.stop().await;
    let start = Instant::now();
    assert_eq!(
        net.request(&[a, b, c], &Command::Read).await?,
        Some((b, current(2, &["draft"])))
    );
    let read = start.elapsed();
    assert_eq!(
        net.request(&[a, b, c], &post(1, "blocked", "denied"))
            .await?,
        Some((b, Outcome::Denied))
    );
    bob.lose_reply.store(true, SeqCst);
    let both = current(3, &["draft", "reply"]);
    assert_eq!(
        net.request(&[a, b, c], &post(2, "two", "reply")).await?,
        Some((c, both))
    );
    println!(
        "after stop: read={read:?} post including lost reply and retry={:?}",
        start.elapsed()
    );
    assert_eq!(
        net.request(&[c], &post(2, "two", "different")).await?,
        Some((c, Outcome::Conflict))
    );

    let alice = host(first.path(), &keys[0], ids, &[&bob, &carol, &client], true).await?;
    alice.isolated.store(true, SeqCst);
    assert!(net.request(&[a], &Command::Read).await?.is_none());
    assert!(
        net.request(&[a], &post(3, "fork", "stranded"))
            .await?
            .is_none()
    );
    let history = ["draft", "reply", "update"];
    assert_eq!(
        net.request(&[b, c], &post(2, "three", "update")).await?,
        Some((b, current(4, &history)))
    );
    alice.isolated.store(false, SeqCst);
    for peer in [a, b, c] {
        assert_eq!(
            net.request(&[peer], &Command::Read).await?,
            Some((peer, current(4, &history)))
        );
        assert_eq!(
            net.request(&[peer], &post(1, "blocked", "denied")).await?,
            Some((peer, Outcome::Denied))
        );
    }
    Ok(())
}
