//! Retain operational state across a change of board writer.
use super::*;

#[test]
fn planned_move_requires_a_complete_copy_and_a_durable_fence() {
    let dir = tempfile::tempdir().unwrap();
    let host = Node::host(dir.path());
    let root = host
        .owner(&["list"])
        .split_whitespace()
        .nth(2)
        .unwrap()
        .to_owned();
    let (running, addr) = host.start();
    host.astral(&[
        "subject",
        BOARD,
        "--delivery",
        "board",
        "--accepts",
        "message",
    ]);
    let journal = host.astral(&["board-read", BOARD])["journal"]
        .as_str()
        .unwrap()
        .to_owned();
    let manager = Holder::new(dir.path().join("manager"));
    let revoked = Holder::new(dir.path().join("revoked"));
    let allowed = Holder::new(dir.path().join("allowed"));
    host.owner(&[
        "grant",
        "issue",
        "--aud",
        &manager.did,
        "--resource",
        BOARD,
        "--verb",
        "publish",
        "--delegate-board",
        &journal,
        "--days",
        "1",
        "--out",
        manager.grant.to_str().unwrap(),
    ]);
    let post = [
        "append", BOARD, "original", "--kind", "message", "--id", "stable",
    ];
    for holder in [&allowed, &revoked] {
        success(manager.delegate(&root, BOARD, holder));
    }
    success(allowed.request(&root, &addr, &post));
    let copy = host.admit("copy", &addr);
    let (backup, gate) = copy.start();
    wait(|| {
        copy.astral(&["status"])["connected"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p == "nas")
    });
    let sent = host.astral(&["mirror", "send", BOARD, gate.rsplit('/').next().unwrap()]);
    let session = sent["session"].as_str().unwrap();
    copy.astral(&[
        "mirror",
        "receive",
        BOARD,
        sent["source"].as_str().unwrap(),
        session,
    ]);
    wait(|| host.astral(&["mirror", "status", BOARD])["confirmed"] == 3);
    let prepare = || {
        copy.astral(&["mirror", "prepare", BOARD, session])["ready"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let stale = prepare();
    success(manager.request(
        &root,
        &addr,
        &["board-withdraw", BOARD, revoked.grant.to_str().unwrap()],
    ));
    wait(|| host.astral(&["mirror", "status", BOARD])["confirmed"] == 4);
    refused(
        host.request(&["mirror", "fence", BOARD, session, &stale]),
        "mismatch",
    );

    // Simulate a damaged projection even though every feed page was acknowledged.
    let db = rusqlite::Connection::open(copy.0.join("store/astral/journal.sqlite")).unwrap();
    db.execute_batch(
        "CREATE TEMP TABLE saved AS SELECT * FROM mirror_items WHERE kind='withdrawal';
        DELETE FROM mirror_items WHERE kind='withdrawal';",
    )
    .unwrap();
    let damaged = prepare();
    refused(
        host.request(&["mirror", "fence", BOARD, session, &damaged]),
        "mismatch",
    );
    assert_eq!(
        host.astral(&["board-read", BOARD])["posts"][0]["id"],
        "stable"
    );
    db.execute_batch("INSERT INTO mirror_items SELECT * FROM saved")
        .unwrap();
    drop(db);
    let ready = prepare();
    refused(
        copy.request(&["mirror", "promote", BOARD, session, &ready]),
        "mismatch",
    );
    let fence = ["mirror", "fence", BOARD, session, &ready];
    let receipt = host.astral(&fence);
    // An unrelated circle cut landing between fence and promotion must
    // neither strand this journal nor disappear during promotion.
    let probe = Holder::new(dir.path().join("probe"));
    let other = "subject:control";
    copy.astral(&["subject", other, "--delivery", "board"]);
    let grant = host.owner(&[
        "grant",
        "issue",
        "--aud",
        &probe.did,
        "--resource",
        other,
        "--verb",
        "publish",
        "--out",
        probe.grant.to_str().unwrap(),
    ]);
    let ping = || probe.request(&root, &gate, &["append", other, "ping", "--id", "probe"]);
    success(ping());
    host.owner(&["grant", "revoke", grant.split_whitespace().next().unwrap()]);
    wait(|| {
        let out = ping();
        !out.status.success() && String::from_utf8_lossy(&out.stderr).contains("denied")
    });
    drop(running);
    let (restarted, old) = host.start();
    assert_eq!(host.astral(&fence), receipt);
    refused(
        host.request(&["subject", BOARD, "--delivery", "board"]),
        "fenced",
    );
    assert!(!allowed.request(&root, &old, &post).status.success());
    drop(restarted);
    let promote = [
        "mirror",
        "promote",
        BOARD,
        session,
        receipt["receipt"].as_str().unwrap(),
    ];
    let promoted = copy.astral(&promote);
    assert_eq!(promoted["journal"], journal);
    refused(ping(), "denied");
    refused(revoked.request(&root, &gate, &post), "denied");
    let retry: serde_json::Value =
        serde_json::from_str(&success(allowed.request(&root, &gate, &post))).unwrap();
    assert_eq!(retry["fresh"], false);
    assert_eq!(
        copy.astral(&["board-read", BOARD])["posts"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    drop(backup);
    let (_again, addr) = copy.start();
    assert_eq!(copy.astral(&promote), promoted);
    refused(revoked.request(&root, &addr, &post), "denied");
    success(allowed.request(
        &root,
        &addr,
        &[
            "append", BOARD, "later", "--kind", "message", "--id", "later",
        ],
    ));
    assert_eq!(copy.astral(&promote), promoted);
    assert_eq!(
        copy.astral(&["board-read", BOARD])["posts"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
}
