# From the Go CLI to Rust

Use `fabric-rs` as the executable. The commands below show the changes
from Go's Linux CLI at `e1570bf`. Supply `--state DIR` for a native
Rust workspace. Put it outside the Go state directory. Use
`--in-circle LABEL` to select a secondary circle.

## Choose a starting point

- To try a service swap without touching your installation, run the
  [diskless VM test](services.md#replace-a-go-service-and-restore-it-inside-the-vm).
  It starts its own Go service and restores it after checking Rust.
- To inspect existing Go inputs while Go is running, use
  `fabric-rs probe --state GO_DIR --check`. This offline check accepts
  a narrower set of proofs than the running mesh.
- To run a separate Rust installation, [create or join a circle](circles.md)
  with a new device identity. Only one node on the machine should
  own `fabric0`, the DNS route and each fixed listener port. For a
  second local test node, use a loopback listener on TCP port zero
  and start it with `up --no-tun`.
- For a bounded trial with an existing identity, read
  [Go-input mesh](../README.md#run-a-persistent-mesh) first. Stop the
  other daemon using that identity. Rust keeps its own snapshot.
  Changes there do not flow back into the stopped Go service's files.

## Inventory a running Go node

Run `python3 scripts/inspect-go.py` on the machine as the Go service
account. It reads the three default local control sockets with curl.
The report includes machine and member names, roles and counts. It
omits key material, file paths, subject names and message bodies.
An unavailable socket means the inventory is incomplete.

Peer reports are the last replies for buckets known to this machine.
Check their age and coverage. Zero reports mean unknown storage.
A count of held files does not verify the bytes or provide a backup.

For a single-circle, non-owner gate with no local application workload,
follow the [bounded trial and recovery steps](services.md#trial-a-single-circle-gate-with-an-existing-go-identity).
For other machines, record the following before a separate migration
rehearsal.

- Check every circle and its owner role. Preserve the original device
  identity, encrypted owner material and signed history.
- Compare Vault subscriptions, object and file counts, storage roots,
  folder transfers, conflicts and held deletions. Verify content from a
  separate copy before reconnecting a writable folder or FUSE mount.
- Preserve hosted journals even with zero pending messages. Account
  for claims, retained replies, monitors and the outbox.

The gate importer starts fresh application stores. Keep the Go service
and its stores available for recovery until an application migration has
been verified on copies.

## Find the equivalent command

| Go command | Rust command or workflow |
| --- | --- |
| `init` or `circle init` | `circle init --name NAME --device DEVICE`. Bare `init` creates a transport key. |
| `join` to show a new device identity | `device` |
| `join -name NAME GATE` | `request --gate GATE --name NAME --circle DID`. Confirm the circle DID independently. |
| `join FILE` or `circle join FILE` | `join FILE`. For an owner bundle, explicitly accept with `--owner-name NAME`. |
| `up`, `status`, `graph` | Same names. Use `status --all` for all local circles. |
| `circle status` | `circle held` for the inventory, `circle list` for the roster, `bucket status` for Vault. |
| `pending`, `approve`, `deny` | `queue list`, `queue approve FINGERPRINT`, `queue deny FINGERPRINT`. A remote operator adds `--gate PEER_ID`. |
| `revoke`, `renew`, `circle restore` | `circle revoke DEVICE`, `circle renew DEVICE --out FILE`, `circle restore DEVICE --out FILE` |
| `renew -expiring` | Preview with `circle expiring`. Apply with `circle expiring --renew`. |
| `queue on`, `queue off` | `config set --queue local` or `config set --queue off`. Configure relaying separately. |
| `dns on`, `dns off` | `config set --dns on` or `config set --dns off`. See [resolver permissions](services.md#let-the-system-service-register-its-dns-route). |
| `peer add ADDR` | `config add pin ADDR` |
| `announce add ADDR`, `announce txt` | `config add announce ADDR`, `announce-txt HOSTNAME` |
| `circle grant new`, `astral key new` | `circle grant new` for an owner, `circle grant new --device` for a sub-key. Both use `circle grant list` and `circle grant revoke ID`. |
| `astral reply` | `astral outcome NAME ID` retains the result. Use `astral release NAME ID` when finished. |
| `astral rm` | `astral remove` |
| `bucket` or the `vault` symlink | [`bucket`](vault.md) |
| `deploy` | `deploy --check HOST` inspects an installed Rust service. See [service upgrades](services.md) before deploying. |

Saved configuration takes effect at the next startup. For gate setup,
see [announcements and enrollment](gates.md). For a signed request and
reply, see [Astral](astral.md). The [parity checklist](../PARITY.md)
records what has been verified and which trials remain open.
