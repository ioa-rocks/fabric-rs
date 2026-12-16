//! End-to-end Astral boards over real Rust peers on loopback. No installed
//! service, TUN, cloud host, or user workspace participates in these tests.
use fabric_client::{Client, Publication};
use serde_json::{Value, json};
use std::fs;

#[path = "boards/delegation.rs"]
mod delegation;
#[path = "boards/lab.rs"]
mod lab;
use lab::{BOARD, Node, refused, success, wait, worker};

#[tokio::test]
async fn late_readers_replay_independently_after_sender_disconnects() {
    let dir = tempfile::tempdir().unwrap();
    let nas = Node::host(dir.path());
    let (_host, addr) = nas.start();
    nas.astral(&["subject", BOARD, "--delivery", "board"]);
    let alice = nas.admit("alice", &addr);
    let bob = nas.admit("bob", &addr);
    let charlie = nas.admit("charlie", &addr);
    {
        let _sender = alice.connected();
        for i in 1..=10 {
            let id = format!("note-{i}");
            let msg = format!("message {i}");
            let args = ["append", BOARD, &msg, "--kind", "message", "--id", &id];
            assert_eq!(alice.astral(&args)["fresh"], true);
            assert_eq!(alice.astral(&args)["fresh"], false);
        }
        refused(
            alice.request(&["append", BOARD, "substitution", "--id", "note-1"]),
            "already used",
        );
    }
    let client = Client::new(&bob.0);
    let journal;
    {
        let _reader = bob.connected();
        // Keep routing to the same host even while removal withdraws its placement.
        bob.astral(&["host", BOARD, "nas"]);
        let mut reader = client.board_reader(BOARD, "timeline");
        let first = reader.read(4).await.unwrap();
        assert_eq!(first.posts.len(), 4);
        assert_eq!(first.after, 4);
        assert!(first.posts[0].author.starts_with("did:"));
        assert_eq!(reader.read(4).await.unwrap().posts[0].seq, 1);
        assert_eq!(reader.commit(&first).await.unwrap(), 4);
        journal = first.journal;
        assert_eq!(reader.read(3).await.unwrap().after, 7);
        // Crash before committing page two.
    }
    let _bob = bob.connected();
    let mut resumed = client
        .board_reader(BOARD, "timeline")
        .with_journal(&journal);
    let rest = resumed.read(10).await.unwrap();
    assert_eq!(rest.posts.len(), 6);
    assert_eq!(rest.posts[0].content, "message 5");
    assert_eq!(resumed.commit(&rest).await.unwrap(), 10);
    assert_eq!(
        bob.astral(&["board-commit", BOARD, &journal, "3", "--cursor", "timeline"])["after"],
        10
    );
    assert!(resumed.read(10).await.unwrap().posts.is_empty());

    let _late = charlie.connected();
    let page = charlie.astral(&["board-read", BOARD, "--cursor", "timeline"]);
    assert_eq!(page["posts"].as_array().unwrap().len(), 10);
    assert_eq!(page["posts"][9]["content"], "message 10");
    assert_eq!(page["journal"], journal);
    refused(
        charlie.request(&["board-commit", BOARD, &journal, "11"]),
        "beyond journal",
    );
    refused(charlie.request(&["claim", BOARD]), "boards accept");
    refused(
        charlie.request(&["append", BOARD, "call", "--reply"]),
        "boards accept",
    );
    assert_eq!(nas.astral(&["status"])["hosted"][0]["pending"], 0);

    nas.astral(&["remove", BOARD]);
    nas.astral(&["subject", BOARD, "--delivery", "board"]);
    let error = resumed.read(10).await.unwrap_err();
    assert!(
        error.to_string().contains("board journal changed"),
        "{error}"
    );
    refused(
        nas.request(&["board-commit", BOARD, &journal, "0"]),
        "journal changed",
    );
    assert_ne!(nas.astral(&["board-read", BOARD])["journal"], journal);
}

#[test]
fn read_grant_is_subject_scoped_and_revocable_without_membership() {
    let dir = tempfile::tempdir().unwrap();
    let nas = Node::host(dir.path());
    let (_host, addr) = nas.start();
    let other = "subject:private";
    for name in [BOARD, other] {
        nas.astral(&["subject", name, "--delivery", "board"]);
        nas.astral(&["append", name, "first", "--kind", "message"]);
    }
    let key = dir.path().join("reader.key");
    let grant = nas.owner(&[
        "grant",
        "new",
        "--gate",
        &addr,
        "--res",
        BOARD,
        "--verbs",
        "read",
        "--out",
        key.to_str().unwrap(),
    ]);
    let read = ["board-read", BOARD];
    let page: Value = serde_json::from_str(&success(worker(&key, &read))).unwrap();
    assert_eq!(page["posts"][0]["content"], "first");
    let commit = [
        "board-commit",
        BOARD,
        page["journal"].as_str().unwrap(),
        "1",
    ];
    success(worker(&key, &commit));
    let resumed: Value = serde_json::from_str(&success(worker(&key, &read))).unwrap();
    assert_eq!(resumed["posts"].as_array().unwrap().len(), 0);
    refused(worker(&key, &["board-read", other]), "denied");
    refused(worker(&key, &["append", BOARD, "not allowed"]), "denied");
    nas.owner(&["grant", "revoke", grant.split_whitespace().next().unwrap()]);
    wait(|| {
        let response = worker(&key, &read);
        !response.status.success() && String::from_utf8_lossy(&response.stderr).contains("denied")
    });
    refused(worker(&key, &commit), "denied");
}

#[test]
fn board_restart_keeps_positions_and_work_queues_stay_private() {
    let dir = tempfile::tempdir().unwrap();
    let nas = Node::host(dir.path());
    let queue = "subject:private-jobs";
    let (host, _) = nas.start();
    nas.astral(&["subject", queue]);
    nas.astral(&["append", queue, "private"]);
    refused(nas.request(&["board-read", queue]), "not a board");
    refused(
        nas.request(&["subject", queue, "--delivery", "board"]),
        "cannot convert",
    );
    assert_eq!(
        nas.astral(&["read", queue])["events"][0]["content"],
        "private"
    );
    refused(
        nas.request(&["subject", BOARD, "--delivery", "board", "--spread"]),
        "spread requires",
    );
    nas.astral(&["subject", BOARD, "--delivery", "board"]);
    refused(
        nas.request(&["subject", BOARD, "--delivery", "shared"]),
        "cannot convert",
    );
    nas.astral(&["append", BOARD, "one"]);
    let page = nas.astral(&["board-read", BOARD]);
    let journal = page["journal"].as_str().unwrap();
    nas.astral(&["board-commit", BOARD, journal, "1"]);
    drop(host);
    let (_restarted, _) = nas.start();
    nas.astral(&["subject", BOARD, "--delivery", "board"]);
    nas.astral(&["append", BOARD, "two"]);
    let next = nas.astral(&["board-read", BOARD, "--journal", journal]);
    assert_eq!(next["posts"].as_array().unwrap().len(), 1);
    assert_eq!(next["posts"][0]["seq"], 2);
    assert_eq!(next["posts"][0]["content"], "two");
    assert_eq!(
        nas.astral(&["board-read", BOARD, "--cursor", "other"])["posts"][0]["content"],
        "one"
    );
}

#[tokio::test]
async fn posted_reference_reaches_a_late_reader_with_bounded_pages() {
    let dir = tempfile::tempdir().unwrap();
    let nas = Node::host(dir.path());
    let (_host, addr) = nas.start();
    Client::new(&nas.0)
        .host_board(BOARD, "message")
        .await
        .unwrap();
    // A local append can be larger than a network frame. Such a post must
    // fail before it consumes a sequence number or blocks future readers.
    let oversized = "x".repeat(256 * 1024);
    let error = Client::new(&nas.0)
        .publish(
            BOARD,
            &Publication {
                id: "too-large",
                kind: "message",
                content: &oversized,
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert!(error.to_string().contains("exceeds"), "{error}");
    let created = success(
        nas.command("bucket")
            .args(["create", "shared", "--passphrase-file"])
            .arg(nas.0.with_extension("pass"))
            .output()
            .unwrap(),
    );
    let bucket: Value = serde_json::from_str(&created).unwrap();
    let id = bucket["id"].as_str().unwrap();
    let alice = nas.admit("alice", &addr);
    let bob = nas.admit("bob", &addr);
    let bytes = b"synthetic working draft\n".repeat(48_000);
    {
        let _sender = alice.connected();
        let client = Client::new(&alice.0);
        let folder = dir.path().join("working");
        fs::create_dir(&folder).unwrap();
        fs::write(folder.join("draft.txt"), &bytes).unwrap();
        wait(|| success(alice.command("bucket").arg("list").output().unwrap()).contains(id));
        success(
            alice
                .command("bucket")
                .args(["place", id, "folder"])
                .arg(&folder)
                .output()
                .unwrap(),
        );
        wait(|| {
            let list = success(nas.command("bucket").arg("list").output().unwrap());
            serde_json::from_str::<Value>(&list).unwrap()[0]["held"] == 1
        });
        let objects: Value = serde_json::from_str(&success(
            alice.command("bucket").args(["ls", id]).output().unwrap(),
        ))
        .unwrap();
        let reference =
            json!({"bucket":id,"object":objects[0]["id"],"hash":objects[0]["blob"]}).to_string();
        let long = "x".repeat(150_000);
        for key in ["first", "second"] {
            let receipt = client
                .publish(
                    BOARD,
                    &Publication {
                        id: key,
                        kind: "message",
                        content: &long,
                        payload_ref: &reference,
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            assert!(receipt.fresh && !receipt.parked);
        }
    }
    let _reader = bob.connected();
    let client = Client::new(&bob.0);
    let mut reader = client.board_reader(BOARD, "timeline");
    let page = reader.read(50).await.unwrap();
    assert_eq!(page.posts.len(), 1);
    assert_eq!(page.after, 1);
    let reference: Value = serde_json::from_str(&page.posts[0].payload_ref).unwrap();
    let bucket = reference["bucket"].as_str().unwrap();
    let object = reference["object"].as_str().unwrap();
    wait(|| {
        let out = bob.command("bucket").args(["ls", bucket]).output().unwrap();
        out.status.success() && success(out).contains(object)
    });
    let download = dir.path().join("download");
    success(
        bob.command("bucket")
            .args(["get", bucket, object, "-o"])
            .arg(&download)
            .output()
            .unwrap(),
    );
    let received = fs::read(download).unwrap();
    assert_eq!(
        blake3::hash(&received).to_hex().as_str(),
        reference["hash"].as_str().unwrap()
    );
    assert!(received == bytes);
    reader.commit(&page).await.unwrap();
    assert_eq!(reader.read(50).await.unwrap().posts[0].id, "second");
}

#[tokio::test]
async fn offline_post_survives_restart_and_reaches_the_original_host_once() {
    let dir = tempfile::tempdir().unwrap();
    let nas = Node::host(dir.path());
    let (host, addr) = nas.start();
    nas.astral(&["subject", BOARD, "--delivery", "board"]);
    let alice = nas.admit("alice", &addr);
    let sender = alice.connected();
    let client = Client::new(&alice.0);
    let event = Publication {
        id: "from-outbox",
        kind: "message",
        content: "offline",
        ..Default::default()
    };
    drop(host);
    wait(|| {
        alice.astral(&["status"])["connected"]
            .as_array()
            .unwrap()
            .is_empty()
    });
    let receipt = client.publish(BOARD, &event).await.unwrap();
    assert!(receipt.parked && receipt.fresh);
    assert_eq!(alice.astral(&["status"])["outbox"], 1);
    drop(sender);

    // Preserve the known bootstrap endpoint across the NAS restart.
    let listen = addr.split_once("/p2p/").unwrap().0;
    success(
        nas.command("config")
            .args(["set", "--listen", listen])
            .output()
            .unwrap(),
    );
    let (_host, _) = nas.start();
    let _sender = alice.connected();
    wait(|| alice.astral(&["status"])["outbox"] == 0);
    let receipt = client.publish(BOARD, &event).await.unwrap();
    assert!(!receipt.parked && !receipt.fresh);
    let page = nas.astral(&["board-read", BOARD]);
    assert_eq!(page["posts"].as_array().unwrap().len(), 1);
    assert_eq!(page["posts"][0]["content"], "offline");
}

#[test]
fn standalone_publisher_keeps_its_key_and_uses_a_public_grant() {
    let dir = tempfile::tempdir().unwrap();
    let host = Node::host(dir.path());
    let (_running, addr) = host.start();
    let issuer = host
        .owner(&["list"])
        .split_whitespace()
        .nth(2)
        .unwrap()
        .to_owned();
    let other = "subject:unrelated";
    for subject in [BOARD, other] {
        host.astral(&["subject", subject, "--delivery", "board"]);
    }
    let bob = Node(dir.path().join("bob"));
    let stranger = Node(dir.path().join("stranger"));
    let did = success(bob.command("device").output().unwrap());
    let wrong = success(stranger.command("device").output().unwrap());
    let proof = dir.path().join("grant.cbor");
    let receipt = host.owner(&[
        "grant",
        "issue",
        "--aud",
        &did,
        "--resource",
        BOARD,
        "--verb",
        "publish",
        "--out",
        proof.to_str().unwrap(),
    ]);
    let check = |file: &std::path::Path, subject: &str, verb: &str| {
        std::process::Command::new(env!("CARGO_BIN_EXE_fabric-rs"))
            .args(["astral", "check-grant", "--identity"])
            .arg(bob.0.join("identity.key"))
            .arg("--grant")
            .arg(file)
            .args(["--issuer", &issuer, "--subject", subject, "--verb", verb])
            .output()
            .unwrap()
    };
    let exact = || {
        serde_json::from_str::<serde_json::Value>(&success(check(&proof, BOARD, "publish")))
            .unwrap()
    };
    assert_eq!(exact()["audience"], did);
    refused(check(&proof, other, "publish"), "exactly");
    refused(check(&proof, BOARD, "read"), "exactly");
    let broad = dir.path().join("broad.cbor");
    host.owner(&[
        "grant",
        "issue",
        "--aud",
        &did,
        "--resource",
        "subject:*",
        "--verb",
        "publish",
        "--out",
        broad.to_str().unwrap(),
    ]);
    refused(check(&broad, BOARD, "publish"), "exactly");
    let request = |client: &Node, root: &str, args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_fabric-rs"))
            .args(["astral", "worker", "--identity"])
            .arg(client.0.join("identity.key"))
            .arg("--grant")
            .arg(&proof)
            .args(["--issuer", root, "--gate", &addr])
            .args(args)
            .output()
            .unwrap()
    };
    let append = [
        "append", BOARD, "hello", "--kind", "message", "--id", "unique",
    ];
    refused(request(&stranger, &issuer, &append), "identity mismatch");
    assert!(!request(&bob, &wrong, &append).status.success());
    success(request(&bob, &issuer, &append));
    let posts = host.astral(&["board-read", BOARD]);
    assert_eq!(posts["posts"][0]["author"], did);
    refused(request(&bob, &issuer, &["board-read", BOARD]), "denied");
    refused(
        request(&bob, &issuer, &["append", other, "wrong"]),
        "denied",
    );
    host.owner(&[
        "grant",
        "revoke",
        receipt.split_whitespace().next().unwrap(),
    ]);
    wait(|| {
        let out = request(&bob, &issuer, &append);
        !out.status.success() && String::from_utf8_lossy(&out.stderr).contains("denied")
    });
    assert_eq!(exact()["revocations_checked"], false);
    assert_eq!(fs::read_dir(bob.0).unwrap().count(), 1);
}

#[test]
fn online_backup_recovers_the_board_and_its_cursor_without_sidecars() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let host = Node::host(dir.path());
    let (process, _) = host.start();
    host.astral(&["subject", BOARD, "--delivery", "board"]);
    let read = ["board-read", BOARD, "--cursor", "test"];
    let append = |id| host.astral(&["append", BOARD, id, "--kind", "message", "--id", id]);
    append("one");
    let page = host.astral(&read);
    let journal = page["journal"].as_str().unwrap();
    host.astral(&["board-commit", BOARD, journal, "1", "--cursor", "test"]);
    append("two");

    let snapshot = dir.path().join("copy.sqlite");
    let backup = ["backup", snapshot.to_str().unwrap()];
    let store = host.0.join("store/astral");
    assert!(store.join("journal.sqlite-wal").metadata().unwrap().len() > 0);
    assert_eq!(host.astral(&backup)["boards"], 1);
    assert_eq!(
        snapshot.metadata().unwrap().permissions().mode() & 0o777,
        0o600
    );
    append("three");
    refused(host.request(&backup), "already exists");
    assert_eq!(host.astral(&read)["posts"].as_array().unwrap().len(), 2);
    drop(process);

    // Restore only this disposable node, with its original identity, and
    // keep the crashed database and WAL isolated from the snapshot.
    fs::rename(&store, dir.path().join("original")).unwrap();
    fs::create_dir(&store).unwrap();
    fs::set_permissions(&store, fs::Permissions::from_mode(0o700)).unwrap();
    fs::copy(snapshot, store.join("journal.sqlite")).unwrap();
    let (_restored, _) = host.start();
    let replay = host.astral(&read);
    assert_eq!(replay["journal"], journal);
    assert_eq!(replay["posts"].as_array().unwrap().len(), 1);
    assert_eq!(replay["posts"][0]["id"], "two");
    assert_eq!(append("two")["fresh"], false);
}

#[path = "boards/mirror.rs"]
mod mirror;
