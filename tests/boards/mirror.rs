use super::lab::{BOARD, Node, Running, refused, wait};
use fabric_client::{Client, Publication};
use serde_json::Value;

fn status(node: &Node) -> Value {
    node.astral(&["mirror", "status", BOARD])
}

pub(super) fn start_copy(node: &Node) -> (Running, String) {
    let (running, addr) = node.start();
    wait(|| {
        node.astral(&["status"])["connected"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "nas")
    });
    (running, addr.rsplit('/').next().unwrap().into())
}

#[tokio::test]
async fn late_mirror_resumes_and_compacts_without_hosting() {
    let temp = tempfile::tempdir().unwrap();
    let host = Node::host(temp.path());
    let (writer, addr) = host.start();
    host.astral(&["subject", BOARD, "--delivery", "board"]);
    let copy = host.admit("backup", &addr);
    let (running, peer) = start_copy(&copy);
    let source = addr.rsplit('/').next().unwrap();
    let client = Client::new(&host.0);
    for i in 1..=67 {
        let post = Publication {
            id: &format!("note-{i}"),
            kind: "message",
            content: "offline history",
            ..Default::default()
        };
        assert!(client.publish(BOARD, &post).await.unwrap().fresh);
    }
    let mut reader = client.board_reader(BOARD, "laptop");
    let first = reader.read(3).await.unwrap();
    reader.commit(&first).await.unwrap();
    refused(
        host.request(&["mirror", "send", BOARD, &peer, "--bytes", "4096"]),
        "budget exhausted",
    );
    refused(
        host.request(&["mirror", "status", BOARD]),
        "no mirror configured",
    );
    let sent = host.astral(&["mirror", "send", BOARD, &peer]);
    let id = sent["session"].as_str().unwrap();
    assert!(id.starts_with(&first.journal));
    assert_eq!(sent["local"], 70);
    assert_eq!(sent["confirmed"], 0);
    refused(host.request(&["remove", BOARD]), "drop the mirror");
    refused(
        host.request(&["subject", BOARD, "--delivery", "board", "--idle-s", "60"]),
        "drop the mirror",
    );
    refused(
        host.request(&["mirror", "drop", BOARD, "old"]),
        "session changed",
    );
    wait(|| status(&host)["last_error"].is_string());
    refused(
        copy.request(&["mirror", "status", BOARD]),
        "no mirror configured",
    );

    copy.astral(&["mirror", "receive", BOARD, source, id]);
    refused(
        copy.request(&["subject", BOARD, "--delivery", "board"]),
        "passive mirror",
    );
    wait(|| status(&host)["confirmed"] == 70);
    assert_eq!(status(&host)["pending_bytes"], 0);
    assert_eq!(status(&host)["compacted"], 70);
    let state = status(&copy);
    assert_eq!(state["posts"], 67);
    assert_eq!(state["snapshot_complete"], true);
    assert_eq!(state["cursors"], 1);
    assert_eq!(state["compacted"], 70);
    assert_eq!(
        copy.astral(&["status"])["hosted"].as_array().unwrap().len(),
        0
    );
    drop(running);

    let args = ["append", BOARD, "while away", "--id", "offline"];
    assert_eq!(host.astral(&args)["fresh"], true);
    assert_eq!(host.astral(&args)["fresh"], false);
    let next = reader.read(4).await.unwrap();
    reader.commit(&next).await.unwrap();
    reader.commit(&next).await.unwrap();
    host.astral(&["drain", BOARD]);
    assert_eq!(status(&host)["local"], 73);
    let (_running, _) = start_copy(&copy);
    wait(|| status(&host)["confirmed"] == 73);
    assert_eq!(status(&copy)["posts"], 68);
    assert_eq!(status(&copy)["cursors"], 1);
    assert!(status(&host)["last_error"].is_null());
    // Check the actual retained CBOR after log compaction independently of status.
    let db = rusqlite::Connection::open_with_flags(
        copy.0.join("store/astral/journal.sqlite"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let item = |kind: &str| -> Value {
        let body:Vec<u8>=db.query_row("SELECT body FROM mirror_items WHERE kind=?1 ORDER BY cast(key AS INTEGER) DESC LIMIT 1",
           [kind],|row|row.get(0)).unwrap();
        ciborium::from_reader(body.as_slice()).unwrap()
    };
    assert_eq!(item("post")["Post"]["content"], "while away");
    assert_eq!(item("cursor")["Cursor"]["seq"], 7);
    assert_eq!(item("settings")["Settings"]["draining"], true);
    drop(db);
    host.astral(&["mirror", "drop", BOARD, id]);
    assert_eq!(reader.read(1).await.unwrap().posts[0].seq, 8);
    assert_eq!(status(&copy)["local"], 73);
    copy.astral(&["mirror", "drop", BOARD, id]);
    let fresh = host.astral(&["mirror", "send", BOARD, &peer]);
    assert_ne!(fresh["session"], id);
    assert_eq!(fresh["local"], 71);
    drop(writer);
    let (_writer, _) = host.start();
    assert_eq!(status(&host)["session"], fresh["session"]);
    assert_eq!(status(&host)["local"], 71);
}

#[test]
fn mirror_quotas_stop_at_transaction_boundaries() {
    let temp = tempfile::tempdir().unwrap();
    let host = Node::host(temp.path());
    let (_running, addr) = host.start();
    host.astral(&["subject", BOARD, "--delivery", "board"]);
    let copy = host.admit("backup", &addr);
    let (_backup, peer) = start_copy(&copy);
    host.astral(&["subject", "subject:jobs"]);
    refused(
        host.request(&["mirror", "send", "subject:jobs", &peer]),
        "expected a local board",
    );
    let sent = host.astral(&["mirror", "send", BOARD, &peer, "--bytes", "4096"]);
    let id = sent["session"].as_str().unwrap();
    let post = "x".repeat(5000);
    refused(
        host.request(&["append", BOARD, &post, "--id", "large"]),
        "budget exhausted",
    );
    assert_eq!(host.astral(&["board-read", BOARD])["after"], 0);
    assert_eq!(status(&host)["local"], 2);
    host.astral(&["mirror", "drop", BOARD, id]);
    let sent = host.astral(&["mirror", "send", BOARD, &peer]);
    let source = sent["source"].as_str().unwrap();
    let id = sent["session"].as_str().unwrap();
    copy.astral(&["mirror", "receive", BOARD, source, id, "--bytes", "4096"]);
    wait(|| status(&host)["confirmed"] == 2);
    assert_eq!(
        host.astral(&["append", BOARD, &post, "--id", "large"])["fresh"],
        true
    );
    wait(|| status(&copy)["last_error"] == "mirror projection budget exhausted");
    assert_eq!(status(&copy)["posts"], 0);
    assert_eq!(status(&copy)["local"], 2);
    assert_eq!(status(&host)["confirmed"], 2);
    assert!(status(&host)["pending_bytes"].as_i64().unwrap() > 5000);
}

#[test]
fn removing_astral_scope_stops_an_enrolled_copy() {
    let temp = tempfile::tempdir().unwrap();
    let host = Node::host(temp.path());
    let (_writer, addr) = host.start();
    host.astral(&["subject", BOARD, "--delivery", "board"]);
    let copy = host.admit("backup", &addr);
    let (_receiver, peer) = start_copy(&copy);
    let sent = host.astral(&["mirror", "send", BOARD, &peer]);
    let id = sent["session"].as_str().unwrap();
    copy.astral(&[
        "mirror",
        "receive",
        BOARD,
        sent["source"].as_str().unwrap(),
        id,
    ]);
    wait(|| status(&host)["confirmed"] == 2);

    wait(|| copy.request(&["board-read", BOARD]).status.success());
    // The link stays up, but the new admission no longer permits board access.
    host.owner(&[
        "renew",
        "backup",
        "--scope",
        "mesh",
        "--out",
        temp.path().join("restricted").to_str().unwrap(),
    ]);
    wait(|| {
        let out = copy.request(&["board-read", BOARD]);
        !out.status.success()
    });
    host.astral(&["append", BOARD, "after withdrawal"]);
    wait(|| status(&host)["last_error"].is_string());
    assert_eq!(status(&host)["confirmed"], 2);
    assert_eq!(status(&copy)["posts"], 0);
    assert!(
        host.astral(&["status"])["connected"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "backup")
    );
    host.astral(&["mirror", "drop", BOARD, id]);
    copy.astral(&["mirror", "drop", BOARD, id]);
    refused(
        host.request(&["mirror", "send", BOARD, &peer]),
        "outside signed scope",
    );
}
