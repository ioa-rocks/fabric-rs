//! Trigger an election only on first use or after losing contact with the
//! cached coordinator. The client can request a campaign but cannot choose
//! a winner, append an election record or bypass a quorum.
use super::*;

struct Client {
    net: Link,
    voters: [PeerId; 3],
    route: Route,
}

impl Client {
    async fn submit(&mut self, cmd: &Command) -> Result<Option<Outcome>> {
        let mut candidate = self.route.voter as usize;
        let mut elect = self.route.term == 0;
        // Bound redirects and campaigns, even under repeated partitions.
        for _ in 0..9 {
            let request = if elect {
                &Command::Campaign(self.route.term)
            } else {
                cmd
            };
            let peer = self.voters[candidate];
            let response = contact(&mut self.net, peer, request).await?;
            match response {
                Some((_, Outcome::Redirect(hint))) if hint.term > self.route.term => {
                    ensure!(hint.voter < 3, "invalid coordinator");
                    self.route = hint;
                    candidate = hint.voter as usize;
                    elect = false;
                }
                None | Some((_, Outcome::Redirect(_))) => {
                    candidate = (candidate + 1) % 3;
                    elect = true;
                }
                Some((_, result)) => {
                    ensure!(!elect, "campaign returned application data");
                    return Ok(Some(result));
                }
            }
        }
        Ok(None)
    }
}

// A transient stream rejection, reconnection or one lost reply should
// not immediately trigger a new term. Retry the same ID first.
async fn contact(
    net: &mut Link,
    peer: PeerId,
    request: &Command,
) -> Result<Option<(PeerId, Outcome)>> {
    let mut response = net.request(&[peer], request).await?;
    for delay in [40, 100] {
        if response.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(delay)).await;
        response = net.request(&[peer], request).await?;
    }
    Ok(response)
}

async fn voter(
    dir: &Path,
    key: &Keypair,
    ids: [PeerId; 4],
    connect: &[&Endpoint],
    resume: bool,
) -> Result<Endpoint> {
    let db = fixture(dir, key)?.db;
    let [a, b, c, client] = ids;
    let open = if resume {
        Coordinated::resume
    } else {
        Coordinated::create
    };
    let node = open(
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
        Some((Placement::Elected(node), client)),
    )
    .await?
    .0)
}

#[tokio::test]
async fn elected_coordinator_serializes_cold_start_and_rotates_on_loss() -> Result<()> {
    tokio::time::timeout(Duration::from_secs(45), trial()).await?
}

async fn trial() -> Result<()> {
    let keys: [Keypair; 4] = std::array::from_fn(|_| Keypair::generate_ed25519());
    let ids = keys.each_ref().map(|k| k.public().to_peer_id());
    let [a, b, c, _] = ids;
    let first = tempfile::tempdir()?;
    let second = tempfile::tempdir()?;
    let third = tempfile::tempdir()?;
    let alice = voter(first.path(), &keys[0], ids, &[], false).await?;
    let bob = voter(second.path(), &keys[1], ids, &[&alice], false).await?;
    let carol = voter(third.path(), &keys[2], ids, &[&alice, &bob], false).await?;
    let (endpoint, mut net) =
        Endpoint::start(keys[3].clone(), &ids, &[&alice, &bob, &carol], None).await?;

    // Three independent route caches and simultaneous streams on one
    // authenticated test client. All prefer the same pinned candidate.
    let cold = || Client {
        net: net.clone(),
        voters: [a, b, c],
        route: Route::default(),
    };
    let (mut x, mut y, mut z) = (cold(), cold(), cold());
    let posts = [
        post(1, "1", "one"),
        post(2, "2", "two"),
        post(3, "3", "three"),
    ];
    let start = Instant::now();
    let results = tokio::try_join!(
        x.submit(&posts[0]),
        y.submit(&posts[1]),
        z.submit(&posts[2])
    )?;
    let initial = Route { term: 1, voter: 0 };
    assert_eq!([x.route, y.route, z.route], [initial; 3]);
    let mut revisions = Vec::new();
    for client in [results.0, results.1, results.2] {
        let Some(Outcome::Current { revision, .. }) = client else {
            anyhow::bail!("lost concurrent post")
        };
        revisions.push(revision);
    }
    revisions.sort();
    assert_eq!(revisions, [2, 3, 4]);
    println!(
        "three concurrent posts including first election: {:?}",
        start.elapsed()
    );
    let Some(Outcome::Current {
        revision: 4,
        posts: mut history,
    }) = x.submit(&Command::Read).await?
    else {
        anyhow::bail!("lost timeline")
    };
    let mut sorted = history.clone();
    sorted.sort();
    assert_eq!(sorted, ["one", "three", "two"]);
    assert!(matches!(
        x.submit(&Command::Withdraw(1)).await?,
        Some(Outcome::Current { revision: 5, .. })
    ));

    // Stop A without handoff. A client elects B on first demand.
    alice.stop().await;
    let start = Instant::now();
    assert_eq!(
        x.submit(&post(1, "4", "blocked")).await?,
        Some(Outcome::Denied)
    );
    let replacement = Route { term: 6, voter: 1 };
    assert_eq!(x.route, replacement);
    println!(
        "first operation after loss including election: {:?}",
        start.elapsed()
    );
    // A delayed campaign referring to the first term cannot unseat B.
    assert_eq!(
        net.request(&[c], &Command::Campaign(1)).await?,
        Some((c, Outcome::Redirect(replacement)))
    );
    let alice = voter(
        first.path(),
        &keys[0],
        ids,
        &[&bob, &carol, &endpoint],
        true,
    )
    .await?;
    // A still thinks it won. A fresh quorum must redirect even a read.
    assert_eq!(
        contact(&mut net, a, &Command::Read).await?,
        Some((a, Outcome::Redirect(replacement)))
    );
    assert_eq!(
        y.submit(&Command::Read).await?,
        Some(Outcome::Current {
            revision: 6,
            posts: history.clone()
        })
    );
    assert_eq!(y.route, replacement);

    // A single missing response must not unseat B or duplicate a post.
    bob.lose_reply.store(true, SeqCst);
    history.push("four".into());
    assert_eq!(
        x.submit(&post(2, "4", "four")).await?,
        Some(Outcome::Current {
            revision: 7,
            posts: history.clone()
        })
    );
    assert_eq!(x.route, replacement);
    // Sustained loss does trigger a new election. Retry the original post
    // through C and retain exactly one event across the term change.
    bob.isolated.store(true, SeqCst);
    assert_eq!(
        x.submit(&post(2, "4", "four")).await?,
        Some(Outcome::Current {
            revision: 8,
            posts: history.clone()
        })
    );
    assert_eq!(x.route, Route { term: 8, voter: 2 });
    bob.isolated.store(false, SeqCst);
    assert_eq!(
        z.submit(&post(1, "5", "still blocked")).await?,
        Some(Outcome::Denied)
    );

    // C remains reachable by clients but cannot reach another voter.
    carol.isolated.store(true, SeqCst);
    assert!(net.request(&[c], &Command::Read).await?.is_none());
    assert!(net.request(&[c], &post(3, "5", "fork")).await?.is_none());
    history.push("five".into());
    assert_eq!(
        x.submit(&post(3, "5", "five")).await?,
        Some(Outcome::Current {
            revision: 10,
            posts: history.clone()
        })
    );
    assert_eq!(x.route, Route { term: 9, voter: 0 });
    carol.isolated.store(false, SeqCst);
    assert_eq!(
        net.request(&[c], &Command::Read).await?,
        Some((c, Outcome::Redirect(x.route)))
    );
    assert_eq!(
        z.submit(&Command::Read).await?,
        Some(Outcome::Current {
            revision: 10,
            posts: history
        })
    );
    drop(alice);
    Ok(())
}
