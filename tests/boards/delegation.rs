//! Exercise public grants with distinct issuer, manager and publisher keys.
use super::lab::{BOARD, Node, refused, success, wait};
use std::{
    path::PathBuf,
    process::{Command, Output},
};

struct Holder {
    key: PathBuf,
    did: String,
    grant: PathBuf,
}

impl Holder {
    fn new(path: PathBuf) -> Self {
        let did = success(Node(path.clone()).command("device").output().unwrap());
        Self {
            did,
            grant: path.with_extension("cbor"),
            key: path.join("identity.key"),
        }
    }

    fn command(&self, op: &str, root: &str) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_fabric-rs"));
        cmd.args(["astral", op, "--issuer", root, "--identity"])
            .arg(&self.key)
            .arg("--grant")
            .arg(&self.grant);
        cmd
    }

    fn delegate(&self, root: &str, subject: &str, to: &Self) -> Output {
        self.command("delegate", root)
            .args([
                "--subject",
                subject,
                "--aud",
                &to.did,
                "--days",
                "30",
                "--out",
            ])
            .arg(&to.grant)
            .output()
            .unwrap()
    }

    fn request(&self, root: &str, addr: &str, args: &[&str]) -> Output {
        self.command("worker", root)
            .args(["--gate", addr])
            .args(args)
            .output()
            .unwrap()
    }
}

#[test]
fn manager_controls_only_its_publishers_and_its_board_incarnation() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let host = Node::host(dir);
    let root = host
        .owner(&["list"])
        .split_whitespace()
        .nth(2)
        .unwrap()
        .to_owned();
    success(
        host.command("config")
            .args(["set", "--vault", "off"])
            .output()
            .unwrap(),
    );
    let (running, addr) = host.start();
    let other = "subject:other";
    for name in [BOARD, other] {
        host.astral(&["subject", name, "--delivery", "board"]);
    }
    let journal = host.astral(&["board-read", BOARD])["journal"]
        .as_str()
        .unwrap()
        .to_owned();
    let bob = Holder::new(dir.join("bob"));
    let other_manager = Holder::new(dir.join("other-manager"));
    let alice = Holder::new(dir.join("alice"));
    let carol = Holder::new(dir.join("carol"));
    let mallory = Holder::new(dir.join("mallory"));

    let provision = |holder: &Holder| {
        host.owner(&[
            "grant",
            "issue",
            "--aud",
            &holder.did,
            "--resource",
            BOARD,
            "--verb",
            "publish",
            "--delegate-board",
            &journal,
            "--days",
            "1",
            "--out",
            holder.grant.to_str().unwrap(),
        ])
    };
    let parent = provision(&bob);
    provision(&other_manager);
    refused(bob.delegate(&root, other, &alice), "exact board");
    let child = success(bob.delegate(&root, BOARD, &alice));
    // The caller requested 30 days from a one-day management grant.
    assert_eq!(
        child.split_once("expires=").unwrap().1,
        parent.split_once("expires=").unwrap().1
    );
    success(bob.delegate(&root, BOARD, &carol));
    success(other_manager.delegate(&root, BOARD, &mallory));
    let next = Holder::new(dir.join("next"));
    refused(alice.delegate(&root, BOARD, &next), "manager grant");
    assert!(!next.grant.exists());

    let post = ["append", BOARD, "hello", "--kind", "message"];
    let read = ["board-read", BOARD];
    let cut = ["board-withdraw", BOARD, alice.grant.to_str().unwrap()];
    for who in [&bob, &alice] {
        refused(who.request(&root, &addr, &read), "denied");
    }
    refused(bob.request(&root, &addr, &post), "denied");
    refused(alice.request(&root, &addr, &cut), "denied");
    refused(
        alice.request(&root, &addr, &["append", other, "out of scope"]),
        "denied",
    );
    refused(other_manager.request(&root, &addr, &cut), "denied");
    refused(
        bob.request(
            &root,
            &addr,
            &["board-withdraw", other, alice.grant.to_str().unwrap()],
        ),
        "denied",
    );
    success(alice.request(&root, &addr, &post));
    let before = host.astral(&read);
    assert_eq!(before["posts"].as_array().unwrap().len(), 1);
    let backup = host.admit("backup", &addr);
    let (passive, peer) = super::mirror::start_copy(&backup);
    let enrollment = host.astral(&["mirror", "send", BOARD, &peer]);
    let session = enrollment["session"].as_str().unwrap();
    backup.astral(&[
        "mirror",
        "receive",
        BOARD,
        enrollment["source"].as_str().unwrap(),
        session,
    ]);
    wait(|| backup.astral(&["mirror", "status", BOARD])["snapshot_complete"] == true);
    success(bob.request(&root, &addr, &cut));
    success(bob.request(&root, &addr, &cut));
    // A withdrawal changes durable authority without adding a post.
    // A replica tracking only the public timeline would miss this change.
    assert_eq!(host.astral(&read), before);
    wait(|| host.astral(&["mirror", "status", BOARD])["confirmed"] == 4);
    let mirror = backup.astral(&["mirror", "status", BOARD]);
    assert_eq!(mirror["posts"], 1);
    assert_eq!(mirror["withdrawals"], 1);
    host.astral(&["mirror", "drop", BOARD, session]);
    drop(passive);
    refused(alice.request(&root, &addr, &post), "denied");
    success(carol.request(&root, &addr, &post));
    drop(running);
    let (_running, addr) = host.start();
    assert!(!host.0.join("store/vault").try_exists().unwrap());
    refused(alice.request(&root, &addr, &post), "denied");
    success(carol.request(&root, &addr, &post));

    host.owner(&["grant", "revoke", parent.split_whitespace().next().unwrap()]);
    wait(|| {
        let out = carol.request(&root, &addr, &["append", BOARD, "retry", "--id", "probe"]);
        !out.status.success() && String::from_utf8_lossy(&out.stderr).contains("denied")
    });
    refused(bob.request(&root, &addr, &cut), "denied");
    success(mallory.request(&root, &addr, &post));
    host.astral(&["remove", BOARD]);
    host.astral(&["subject", BOARD, "--delivery", "board"]);
    refused(mallory.request(&root, &addr, &post), "denied");
}

#[path = "handoff.rs"]
mod handoff;

#[path = "ordered.rs"]
mod ordered;
