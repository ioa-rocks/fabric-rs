#!/usr/bin/env python3
"""Check a single-circle gate before, during and after a service swap."""
import argparse
import ipaddress
import json
import os
import subprocess
import time
from pathlib import Path


def api(folder, endpoint="status"):
    sock = Path.home() / folder / "control.sock"
    return json.loads(subprocess.check_output([
        "curl", "--unix-socket", sock, "-fsS", "--max-time", "6",
        "http://localhost/v0/" + endpoint,
    ], timeout=8, stderr=subprocess.PIPE))


def require(condition, message):
    if not condition:
        raise ValueError(message)


def overlay(address):
    subprocess.run(["ping", "-I", "fabric0", "-c1", "-W3", address],
                   stdout=subprocess.DEVNULL, check=True, timeout=6)


def go_overlay(node, operator):
    name = operator["name"] + ".fabric"
    if os.environ.get("FABRIC_GO_DIRECT_DNS") != "1":
        overlay(name)
        return
    # Some older Go services bind DNS but lack permission to configure resolved.
    resolver = ipaddress.IPv4Interface(node["overlay_ip"])
    expected = ipaddress.IPv4Interface(operator["ip"]).ip
    require(expected in resolver.network, "operator outside this overlay")
    addresses = subprocess.check_output(
        ["ip", "-4", "-o", "addr", "show", "dev", "fabric0"], text=True, timeout=5)
    require(str(resolver) in addresses.split(), "unexpected Go resolver interface")
    answer = subprocess.check_output(
        ["dig", "+short", "+time=2", "+tries=1", "@" + str(resolver.ip), name + ".", "A"],
        text=True, timeout=5)
    require(answer.split() == [str(expected)], "unexpected Go DNS answer")
    overlay(str(expected))
    print("Verified Go DNS directly on fabric0 and pinged the operator.", flush=True)


def go(args):
    override = os.environ.get("FABRIC_GATE_CONFIG")
    if override:
        original = json.loads((Path.home() / ".config/fabric/config.json").read_text())
        proposed = json.loads(Path(override).read_text())
        require(not original.get("announce_addrs"), "Go already has announcements")
        addresses = proposed.pop("announce_addrs", None)
        original.pop("announce_addrs", None)
        require(original == proposed and isinstance(addresses, list) and addresses,
                "only public gate announcements may be added")
    node = api(".config/fabric")
    require(node["peer_id"] == args.peer, "unexpected gate identity")
    require(node["queue_host"] and node["tun_active"] and node["dns_active"], "Go services incomplete")
    require(not node["master"] and len(node["circles"]) == 1, "expected one non-owner circle")
    peers = {p["id"]: p for p in node["peers"] if p["connected"] and p["member"]}
    require(args.operator in peers, "operator offline")
    require(any(p.get("relay") and p.get("queue_host") for p in peers.values()), "no other gate online")
    require(not api(".config/fabric", "pending"), "admission queue not empty")
    buckets = api(".local/share/vault", "buckets") or []
    for b in buckets:
        require(not any(b.get(k) for k in ("held", "folder", "mounts", "sub")),
                "gate has local Vault data or placements")
    astral = api(".local/share/astral")
    require(not any(astral.get(k) for k in ("hosted", "outbox", "outbox_failed")), "Astral in use")
    go_overlay(node, peers[args.operator])
    print("Go identity, overlay, DNS, queue, other gate and application sockets verified.",
          len(peers), "connected peers.", len(buckets), "bucket catalogs.", flush=True)


def rust(args):
    stage = Path(__file__).resolve().parent
    root = args.native or stage
    report = json.loads(subprocess.check_output(
        [stage / "fabric-rs", "status", "--state", root], timeout=8, stderr=subprocess.PIPE))
    require(report["local"] == args.peer, "Rust identity mismatch")
    require(all(report[k] for k in ("relay", "listed", "queue_host", "overlay", "dns")),
            "Rust gate services incomplete")
    require(report["announced"], "missing public announcements")
    if args.native:
        require(report["vault"], "Vault disabled")
        vault = api(root / "store/vault")
        astral = api(root / "store/astral")
        require(vault["peer_id"] == args.peer and astral["mesh"], "application identity or mesh")
        domains = subprocess.check_output(["resolvectl", "domain", "fabric0"], timeout=5, text=True)
        require("~fabric" in domains.split(), "waiting for link DNS registration")
    else:
        require(not report["vault"], "unexpected Vault service")
    peers = {m["peer"]: m for m in report["members"] if any(
        link["sync"] and link["ping"] for link in m["links"])}
    require(args.operator in peers, "waiting for authenticated operator sync and ping")
    overlay(peers[args.operator]["name"] + ".fabric")
    if args.native:
        print(vault["buckets"], "bucket catalogs.", len(astral["placements"]), "subject placements.")
    print("Rust identity, relay, queue, announcements, overlay and DNS verified.",
          len(peers), "peers synced and pinged.", flush=True)


def wait_for(check, seconds):
    deadline = time.monotonic() + seconds
    while True:
        try:
            check()
            return True
        except (ValueError, KeyError, subprocess.SubprocessError, OSError) as error:
            if time.monotonic() >= deadline:
                print("Check failed:", error, flush=True)
                return False
            time.sleep(2)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("peer")
    parser.add_argument("operator")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--native", type=Path, help="Verify a native workspace")
    mode.add_argument("--watch", action="store_true", help="Observe a 90-second trial and restoration")
    args = parser.parse_args()
    if args.native:
        raise SystemExit(0 if wait_for(lambda: rust(args), 65) else 1)
    if not args.watch:
        go(args)
    else:
        passed = wait_for(lambda: rust(args), 75)
        restored = wait_for(lambda: go(args), 180)
        raise SystemExit(0 if passed and restored else 1)
