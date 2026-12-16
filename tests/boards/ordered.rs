//! Three real listed Fabric daemons. No local API or circle membership
//! for the manager, its delegated writer, or the independent reader.
use super::{BOARD, Holder, Node, refused, success, wait};
use serde_json::Value;
use std::{fs, net::TcpListener, process::Output};

fn provision(node: &Node) -> (super::super::lab::Running, String) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    success(
        node.command("config")
            .args([
                "set",
                "--vault",
                "off",
                "--listen",
                &format!("/ip4/127.0.0.1/tcp/{port}"),
            ])
            .output()
            .unwrap(),
    );
    drop(listener);
    node.start()
}

fn ready(node: &Node, count: usize) {
    wait(|| {
        node.astral(&["status"])["connected"]
            .as_array()
            .unwrap()
            .len()
            == count
    });
}

fn json(out: Output) -> Value {
    serde_json::from_str(&success(out)).unwrap()
}

#[test]
fn ordered_survives_coordinator_loss_with_grants_cursors_and_withdrawals() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let a = Node::host(dir);
    let root = a
        .owner(&["list"])
        .split_whitespace()
        .nth(2)
        .unwrap()
        .to_owned();
    let (first, aa) = provision(&a);
    let b = a.admit("second", &aa);
    let c = a.admit("third", &aa);
    let (second, bb) = provision(&b);
    let (third, cc) = provision(&c);
    ready(&a, 2);
    drop((first, second, third));

    let manifest = dir.join("placement.cbor");
    let path = manifest.to_str().unwrap();
    let journal = a.owner(&[
        "grant",
        "placement",
        "--subject",
        BOARD,
        "--gate",
        &aa,
        "--gate",
        &bb,
        "--gate",
        &cc,
        "--out",
        path,
    ]);
    let mut broken = fs::read(&manifest).unwrap();
    *broken.last_mut().unwrap() ^= 1;
    let bad = dir.join("bad.cbor");
    fs::write(&bad, broken).unwrap();
    for (node, p1, p2) in [(&a, &bb, &cc), (&b, &aa, &cc), (&c, &aa, &bb)] {
        success(
            node.command("config")
                .args(["set", "--pin", p1, "--pin", p2])
                .output()
                .unwrap(),
        );
        let install = |p: &str| {
            node.command("circle")
                .args(["grant", "install-placement", p])
                .output()
                .unwrap()
        };
        assert!(!install(bad.to_str().unwrap()).status.success());
        success(install(path));
        refused(install(path), "already installed");
    }
    let manager = Holder::new(dir.join("manager"));
    let alice = Holder::new(dir.join("alice"));
    let bob = Holder::new(dir.join("bob"));
    let reader = Holder::new(dir.join("reader"));
    let grant = a.owner(&[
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
        "--out",
        manager.grant.to_str().unwrap(),
    ]);
    a.owner(&[
        "grant",
        "issue",
        "--aud",
        &reader.did,
        "--resource",
        BOARD,
        "--verb",
        "read",
        "--out",
        reader.grant.to_str().unwrap(),
    ]);
    success(manager.delegate(&root, BOARD, &alice));
    success(manager.delegate(&root, BOARD, &bob));
    let run = |who: &Holder, args: &[&str]| {
        who.command("worker", &root)
            .args(["--placement", path])
            .args(args)
            .output()
            .unwrap()
    };
    let post = ["append", BOARD, "hello", "--id", "first"];
    let next = ["append", BOARD, "reply", "--id", "second"];
    let read = ["board-read", BOARD];
    let (first, _) = a.start();
    let (second, _) = b.start();
    let (_third, _) = c.start();
    for n in [&a, &b, &c] {
        ready(n, 2);
    }
    refused(
        a.request(&["subject", BOARD, "--delivery", "board"]),
        "ordered placement",
    );
    refused(
        reader
            .command("worker", &root)
            .args(["--placement", path, "--placement-hash", "wrong"])
            .args(read)
            .output()
            .unwrap(),
        "placement hash mismatch",
    );
    refused(run(&alice, &read), "denied");
    refused(run(&reader, &post), "denied");
    assert_eq!(json(run(&alice, &post))["fresh"], true);
    assert_eq!(json(run(&reader, &read))["posts"][0]["content"], "hello");
    success(run(
        &reader,
        &["board-commit", BOARD, &journal, "1", "--cursor", "timeline"],
    ));
    let cut = ["board-withdraw", BOARD, bob.grant.to_str().unwrap()];
    success(run(&manager, &cut));
    drop(first);
    ready(&b, 1);
    refused(run(&bob, &next), "denied");
    assert_eq!(json(run(&alice, &post))["fresh"], false);
    assert_eq!(json(run(&alice, &next))["fresh"], true);
    let resumed = json(run(&reader, &["board-read", BOARD, "--cursor", "timeline"]));
    assert_eq!(resumed["journal"], journal);
    assert_eq!(resumed["posts"].as_array().unwrap().len(), 1);
    assert_eq!(resumed["posts"][0]["content"], "reply");

    drop(second);
    ready(&c, 0);
    refused(run(&reader, &read), "unavailable");
    refused(
        run(&alice, &["append", BOARD, "isolated", "--id", "third"]),
        "unavailable",
    );
    let (_first, _) = a.start();
    ready(&a, 1);
    assert_eq!(
        json(run(&reader, &read))["posts"].as_array().unwrap().len(),
        2
    );
    refused(run(&bob, &next), "denied");
    a.owner(&["grant", "revoke", grant.split_whitespace().next().unwrap()]);
    wait(|| {
        let out = run(&alice, &post);
        !out.status.success() && String::from_utf8_lossy(&out.stderr).contains("denied")
    });
    assert_eq!(
        json(run(&reader, &read))["posts"].as_array().unwrap().len(),
        2
    );
}
