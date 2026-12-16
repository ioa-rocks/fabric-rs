#!/usr/bin/env python3
"""Summarize a running Go node before migration. No keys, paths or content."""
import json
from pathlib import Path
import platform
import subprocess
import sys
import time


def read(folder, endpoint="status"):
    path = Path.home() / folder / "control.sock"
    return json.loads(subprocess.check_output([
        "curl", "-fsS", "--max-time", "8", "--unix-socket", path,
        "http://localhost/v0/" + endpoint,
    ], timeout=10))


def peer_reports(peers, buckets, now):
    # Match by authenticated identity. A missing report is not an empty store.
    for peer in peers:
        if not peer.get("member"):
            continue
        reports = [p for bucket in buckets for p in bucket.get("peers", [])
                   if p["peer_id"] == peer["id"]]
        entry = {"name": peer["name"], "online": peer["connected"],
                 "agent": peer.get("agent"), "bucket_reports": len(reports)}
        if reports:
            entry.update(
                oldest_report_seconds=max(0, int(now - min(p["at"] for p in reports) / 1e9)),
                full=sum(p.get("mode") == "full" for p in reports),
                folders=sum(bool(p.get("folder")) for p in reports),
                files=sum(p["files"] for p in reports),
                held=sum(p["held"] for p in reports),
            )
        yield entry


def inventory():
    node = read(".config/fabric")
    pending = read(".config/fabric", "pending") if node.get("queue_host") else []
    vault = read(".local/share/vault")
    buckets = read(".local/share/vault", "buckets") or []
    astral = read(".local/share/astral")
    if vault["peer_id"] != node["peer_id"] or not vault["mesh"] or not astral["mesh"]:
        raise ValueError("application sockets do not show the active Fabric node")
    if len(buckets) != vault["buckets"]:
        raise ValueError("bucket inventory changed, repeat the check")
    folders = vault.get("folders", [])
    mounts = vault.get("mounts", [])
    hosted = astral.get("hosted", [])
    return {
        "node": node["name"], "agent": node["agent"],
        "machine": platform.machine(), "libc": platform.libc_ver(),
        "circle_roles": [c["role"] for c in node["circles"]],
        "queue_host": node.get("queue_host", False),
        "pending_admissions": len(pending or []),
        "vault": {
            "buckets": len(buckets), "subscriptions": sum(bool(b.get("sub")) for b in buckets),
            **{key: sum(b.get(key, 0) for b in buckets)
               for key in ("objects", "files", "held", "conflicts", "held_deletions")},
            "mounts": len(mounts), "mounted": sum(m["mounted"] for m in mounts),
            "folders": len(folders), "available": sum(f["available"] for f in folders),
            "pending_up": sum(f["pending_up"] for f in folders),
            "pending_down": sum(f["pending_down"] for f in folders),
        },
        "astral": {
            "hosted": len(hosted), "pending": sum(h["pending"] for h in hosted),
            "retained_calls": sum(h.get("calls", 0) for h in hosted),
            "claims": len(astral.get("claims", [])), "outbox": astral["outbox"],
            "monitors": len(astral.get("monitors", [])),
        },
        "peer_observations": list(peer_reports(node["peers"], buckets, time.time())),
    }


if __name__ == "__main__":
    try:
        print(json.dumps(inventory(), indent=2))
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError) as error:
        sys.exit(f"Incomplete Go inventory ({error})")
