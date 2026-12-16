"""Run from the repository root with the sibling Fabric Python SDK."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import json
import os
import signal
import sqlite3
import subprocess
import tempfile
import time

from aethera import Event, Fabric
from aethera.transport import FabricError


BIN = Path(os.environ.get("FABRIC_RS", "target/debug/fabric-rs")).resolve()
SUBJECT = "subject:queues/jobs"


def run(*args, stdin=None):
    return subprocess.check_output([BIN, *args], input=stdin, text=True, timeout=15).strip()


def remote_worker(path, root, secret, caller):
    """A different node takes the lease, signs and returns the reply."""
    leaf = path / "leaf"
    info = json.loads(run("status", "--state", root))
    addr = info["listening"][0] + "/p2p/" + info["local"]
    device = run("device", "--state", leaf)
    bundle = path / "admission"
    run("circle", "admit", "--state", root, device, "--name", "worker",
        "--passphrase-file", secret, "--gate", addr, "--out", bundle)
    run("join", "--state", leaf, bundle, "--listen", "/ip4/127.0.0.1/tcp/0")
    key = path / "leaf.key"
    run("circle", "grant", "new", "--state", leaf, "--device", "--verbs", "claim",
        "--res", SUBJECT, "--out", key)
    with subprocess.Popen([BIN, "up", "--state", leaf, "--no-tun"],
                          stdout=subprocess.DEVNULL) as process:
        try:
            state = leaf / "store/astral"
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise RuntimeError("worker exited")
                if (state / "control.sock").exists():
                    info = json.loads(run("astral", "--state", leaf, "status"))
                    if any(p["name"] == SUBJECT for p in info["placements"]):
                        break
                time.sleep(0.1)
            else:
                raise TimeoutError("no worker route")
            # Lose a registry snapshot with the link still up. Neither
            # endpoint redeclares the subject or restarts.
            db = sqlite3.connect(state / "journal.sqlite")
            with db:
                assert db.execute("DELETE FROM placements WHERE name=?", (SUBJECT,)).rowcount == 1
            db.close()
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                info = json.loads(run("astral", "--state", leaf, "status"))
                if any(p["name"] == SUBJECT for p in info["placements"]):
                    break
                time.sleep(0.2)
            else:
                raise TimeoutError("missed registry snapshot was not repaired")
            worker = Fabric(queue_state=state, key=key).queue("jobs")
            with ThreadPoolExecutor(max_workers=1) as pool:
                waiting = pool.submit(worker.wait, timeout=5)
                call = caller.request(Event(kind="request", source="caller", content="remote"))
                assert waiting.result() == "mail"
            [item] = worker.claim(consumer="remote")
            assert item.event.id == call.id
            assert worker.complete(call.id, Event(kind="result", source="worker", content="ok"))
            result = call.result(timeout=3)
            assert result.content == "ok" and result.signer == json.loads(key.read_text())["did"]
            call.release()
            print("Python SDK completed a signed call across two Rust nodes")
        finally:
            if process.poll() is None:
                process.send_signal(signal.SIGINT)
                process.wait(timeout=5)


def lab(path):
    root = path / "node"
    queue_state = root / "store/astral"
    secret = path / "pass"
    secret.write_text("example")
    secret.chmod(0o600)
    run("circle", "init", "--state", root, "--device", "desk", "--name", "lab",
        "--listen", "/ip4/127.0.0.1/tcp/0", "--passphrase-file", secret)

    def cli(*args, stdin=None):
        return json.loads(run("astral", "--state", root, *args, stdin=stdin))

    def grant(verbs):
        key = path / verbs
        run("circle", "grant", "new", "--state", root, "--device", "--verbs",
            verbs, "--res", SUBJECT, "--out", key)
        return key

    def start():
        node = subprocess.Popen([BIN, "up", "--state", root, "--no-tun"],
                                stdout=subprocess.DEVNULL)
        for _ in range(100):
            if node.poll() is not None:
                raise RuntimeError("Rust daemon exited")
            if (queue_state / "control.sock").exists():
                check = subprocess.run([BIN, "astral", "--state", root, "status"],
                                       capture_output=True, timeout=3)
                if check.returncode == 0:
                    return node
            time.sleep(0.03)
        node.kill()
        node.wait()
        raise TimeoutError("Rust daemon startup")

    worker_key, caller_key = grant("claim"), grant("publish")
    caller = Fabric(queue_state=queue_state, key=caller_key).queue("jobs")
    worker = Fabric(queue_state=queue_state, key=worker_key).queue("jobs")
    node = start()
    try:
        Fabric(queue_state=queue_state).queue("jobs").host(delivery="shared")
        try:
            worker.publish(Event(kind="request", source="fake"))
        except FabricError as error:
            assert "permission denied" in str(error), error
        else:
            raise AssertionError("claim-only key published")
        pending = caller.request(Event(id="job", kind="request", source="client", content="work"))
        assert worker.wait(timeout=1) == "mail"
        [claimed] = cli("--key", worker_key, "claim", SUBJECT)
        assert claimed["awaited"] and claimed["event"]["id"] == pending.id
        # Abort just after writing the result, before the acknowledgment.
        # Both the call update and the ack must roll back, leaving a live lease.
        with sqlite3.connect(queue_state / "journal.sqlite") as db:
            db.execute("""CREATE TRIGGER fail_ack BEFORE UPDATE OF acked_by ON events
                BEGIN SELECT RAISE(ABORT, 'failed acknowledgment'); END""")
        try:
            worker.complete(pending.id, Event(kind="result", source="sdk", content="lost"))
        except FabricError as error:
            assert "failed acknowledgment" in str(error), error
        else:
            raise AssertionError("injected failure was ignored")
        assert pending.result(timeout=0) is None
        assert cli("status")["hosted"][0]["pending"] == 1
        db.execute("DROP TRIGGER fail_ack")
        db.close()
        assert cli("--key", worker_key, "complete", SUBJECT, pending.id, "-", stdin="done\n\n")["delivered"]
        page = cli("read", SUBJECT, "--cursor", "consumer")
        assert page["events"][0]["id"] == pending.id
        cli("cursor", SUBJECT, "consumer", str(page["after"]))

        # Deliberately lose every in-memory object after a successful commit.
        node.kill()
        node.wait(timeout=5)
        node = start()
        recovered = caller.call_handle(pending.id)
        result = recovered.result(timeout=1)
        assert result.content == "done" and result.signer and result.signature
        recovered.release()
        assert cli("read", SUBJECT, "--cursor", "consumer")["events"] == []
        assert worker.claim(consumer="sdk") == []
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(cli, "--key", caller_key, "call", SUBJECT, "-", "--timeout-s", "5",
                                 stdin="next\n仕事 \n\n")
            assert worker.wait(timeout=4) == "mail"
            [item] = worker.claim(consumer="sdk")
            assert item.event.content == "next\n仕事 "
            assert worker.complete(item.event.id, Event(kind="result", source="sdk", content="完了"))
            assert future.result()["content"] == "完了"
        hosted = cli("status")["hosted"][0]
        assert hosted["pending"] == 0 and hosted["calls"] == 0
        print("Python SDK and Rust CLI signed both ways, recovered reply and cursor after SIGKILL")
        remote_worker(path, root, secret, caller)
    finally:
        if node.poll() is None:
            node.send_signal(signal.SIGINT)
            node.wait(timeout=5)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        lab(Path(directory))
