//! Two independent metadata feeds per bucket. Vault alone evaluates
//! the bucket rules, verifies signed policy and reconciles revisions.
use super::*;
use crate::participation::{Access, Participation};
use fabric_replica::{Feed, Page, Scope};

fn revision(bytes: &str) -> Revision {
    Revision {
        kind: "file".into(),
        size: bytes.len() as u64,
        blob: blake3::hash(bytes.as_bytes()).to_hex().to_string(),
        ..Default::default()
    }
}

fn feed(s: &Session<'_>, bucket: &str, source: PeerId, target: PeerId) -> Result<Feed> {
    let scope = Scope {
        resource: &format!("{}/bucket/{bucket}", s.ledger.root),
        incarnation: bucket,
        source: &source.to_string(),
    };
    Feed::open(
        s.db,
        scope,
        &s.me.peer.to_string(),
        &target.to_string(),
        65536,
    )
}

async fn edit(
    store: &Store,
    target: PeerId,
    genesis: Vec<u8>,
    policy: Vec<u8>,
    base: Object,
    text: &'static str,
) -> Result<Page> {
    // Capture in the same transaction as the local edit.
    let (id, start) = store
        .run(move |s| {
            s.create(&genesis, &policy)?;
            let b = s.bucket("shared")?;
            s.save(&b, &base)?;
            s.replace(&b, &base, revision(text))?;
            let edited = s.object(&b, &base.id, false)?;
            let feed = feed(s, &b.id, s.me.peer, target)?;
            let start = feed.status(s.db)?.local;
            feed.record(s.db, &encode(&edited)?)?;
            Ok((b.id, start))
        })
        .await?;
    // Export only after commit, rechecking permission for this target.
    store
        .local(move |s| {
            ensure!(s.policy.shares(&id, target), "local sharing disabled");
            s.peer_may(target, &id, "sync")?;
            feed(s, &id, s.me.peer, target)?.page(s.db, &target.to_string(), start)
        })
        .await
}

async fn replay(
    store: &Store,
    writer: PeerId,
    page: &Page,
    genesis: &[u8],
    policy: &[u8],
) -> Result<()> {
    let page = Page::decode(&page.encode())?;
    let genesis = genesis.to_owned();
    let policy = policy.to_owned();
    store
        .run(move |s| {
            let id = bucket::verify(&genesis, s.ledger)?.0;
            // Normal snapshot reception may ignore an unauthorized edit. A
            // replica must refuse it before retaining or confirming its bytes.
            s.peer_may(writer, &id, "sync")?;
            s.peer_may(writer, &id, "write")?;
            s.allow(&id, "sync")?;
            let copy = feed(s, &id, writer, s.me.peer)?;
            copy.apply_in(s.db, &writer.to_string(), &page, |_, payload| {
                s.receive(
                    writer,
                    Batch {
                        genesis: genesis.clone().into(),
                        policy: policy.clone().into(),
                        objects: Some(vec![payload.to_vec().into()]),
                        locations: None,
                    },
                )
            })?;
            ensure!(
                copy.status(s.db)?.local == page.end(),
                "unexpected checkpoint"
            );
            Ok(())
        })
        .await
}

#[tokio::test]
async fn opposite_replication_orders_preserve_both_file_heads() -> Result<()> {
    let (owner, root) = signing_key()?;
    let (genesis, policy) = bucket::create(&owner, root.clone(), "shared".into())?;
    let mut ledger = Ledger::new(root);
    let id = bucket::verify(&genesis, &ledger)?.0;
    let writers = [1, 2].map(|n| device(&mut ledger, n, &id, &["sync", "write"]));
    let reader = device(&mut ledger, 3, &id, &["sync"]);
    let base = Object::new("notes.txt".into(), revision("base"), "seed", 1)?;
    let dir = tempfile::tempdir()?;
    let open = |name: &str, peer, access| {
        Store::open(
            &dir.path().join(name),
            &ledger,
            peer,
            true,
            Participation {
                vault_default: access,
                ..Default::default()
            },
        )
    };
    let mut pages = Vec::new();
    for (writer, text) in writers.into_iter().zip(["left", "right"]) {
        let store = open(text, writer, Access::Share)?;
        let page = edit(
            &store,
            reader,
            genesis.clone(),
            policy.clone(),
            base.clone(),
            text,
        )
        .await?;
        pages.push((writer, page));
    }
    let blocked = open("blocked", reader, Access::Deny)?;
    assert!(
        replay(&blocked, writers[0], &pages[0].1, &genesis, &policy)
            .await
            .is_err()
    );
    let mut results = Vec::new();
    for name in ["ab", "ba"] {
        let store = open(name, reader, Access::Metadata)?;
        for (writer, page) in &pages {
            replay(&store, *writer, page, &genesis, &policy).await?;
            replay(&store, *writer, page, &genesis, &policy).await?;
        }
        let object_id = base.id.clone();
        let obj = store
            .local(move |s| {
                let b = s.bucket("shared")?;
                let obj = s.object(&b, &object_id, false)?;
                assert_eq!(b.mode, "none");
                for head in &obj.heads {
                    assert!(!s.blobs.path(&head.blob)?.exists());
                }
                Ok(obj)
            })
            .await?;
        assert_eq!(obj.heads.len(), 2);
        for text in ["left", "right"] {
            assert!(obj.heads.iter().any(|h| h.blob == revision(text).blob));
        }
        results.push(obj);
        pages.reverse();
    }
    assert_eq!(results[0], results[1]);
    Ok(())
}
