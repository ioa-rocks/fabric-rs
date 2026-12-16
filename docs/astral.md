# Run a durable queue

Native `up` serves a local Astral journal in the workspace. The Rust CLI,
the Go Astral daemon client and the Python SDK can share that journal.
Authenticated Go and Rust members of the same circle can reach the host
over `/astral/subject/2`. SDK clients use their local daemon socket. A standalone worker can
dial a listed host directly with a signed grant.

For one timeline with independent readers, [use a board](boards.md).
The examples below use work queues with leases.

## Try a request and a reply

Start the [loopback desk](circles.md) and leave it running. In another
terminal set `lab` to the same temporary directory. Use a fresh subject
for each walkthrough so the example IDs are new.

```sh
bin=./target/debug/fabric-rs
root="$lab/desk"
jobs=subject:queues/jobs
"$bin" astral --state "$root" subject "$jobs" --delivery shared --accepts request
"$bin" circle grant new --state "$root" --device --verbs claim \
    --res "$jobs" --out "$lab/jobs.key"
"$bin" astral --state "$root" append "$jobs" 'hello' --id job1 --reply
"$bin" astral --state "$root" --key "$lab/jobs.key" claim "$jobs" --consumer example
"$bin" astral --state "$root" --key "$lab/jobs.key" complete "$jobs" job1 'done'
"$bin" astral --state "$root" outcome "$jobs" job1
"$bin" astral --state "$root" release "$jobs" job1
```

The caller can read the result again until release. Save the request ID
to resume after a restart. For a short-lived caller, `astral call` appends,
waits up to `--timeout-s` and releases the call on return. A timeout leaves
work in the queue. A plain `ack` on an awaited request closes it without
a reply. The host keeps up to 100 unreleased requests per principal and
circle. A call idle for ten minutes expires independently of its event.

Use `-` for the content of `append`, `call` or `complete` to read UTF-8
from stdin. This also works on standalone workers for `append` and
`complete`. The CLI removes trailing line feeds before signing and
preserves embedded newlines and spaces. It reads at most 256 KiB plus
one byte to detect oversized input. Leave room for the rest of the
message within the network frame.

```sh
printf 'first line\nsecond line\n' | "$bin" astral --state "$root" append "$jobs" -
```

## Work across nodes

Start both devices in the [loopback example](circles.md). Declare the
queue on the desk using the previous example. On the leaf, keep the
same `lab`, `bin` and `jobs` variables. Check `placements` for the queue
on the desk. Issue the worker key under the leaf's own admission.

```sh
leaf="$lab/leaf"
"$bin" astral --state "$leaf" status
"$bin" circle grant new --state "$leaf" --device --verbs claim \
    --res "$jobs" --out "$lab/leaf.key"
"$bin" astral --state "$lab/desk" append "$jobs" 'remote work' --id job2 --reply
"$bin" astral --state "$leaf" --key "$lab/leaf.key" claim "$jobs" --consumer runner
"$bin" astral --state "$leaf" --key "$lab/leaf.key" complete "$jobs" job2 'finished'
"$bin" astral --state "$lab/desk" outcome "$jobs" job2
"$bin" astral --state "$lab/desk" release "$jobs" job2
```

A member advertises its own hosted subjects after authentication, on
local changes and again every ten seconds. Peers check the speaker's
`host` authority for each subject. A previously learned route stays on
disk while the host is offline. If a known host is unreachable, a
one-way device append may return `parked: true`. Check `outbox` and
`outbox_failed` in status. The node retries queued events on registry
refresh. A terminal rejection stays recorded as failed. Signed worker
sends, requests awaiting replies and explicit host refusals return an
error directly. Wire frames have a 256 KiB limit. Keep text short and
pass large data by reference.

To distribute a shared queue, declare the same name with
`--delivery shared --spread` on each participating host. The publisher
ranks hosts by a hash of the queue identity and peer ID. It skips hosts
that are draining or unreachable. Consumers rotate through hosts.
The daemon remembers the host of a call or claim for follow-up actions.
A transport error during a claim or outcome read allows one retry on the
same connected host within the original eight-second deadline. A host
refusal ends the attempt. Release a reply after verifying it.
Declaring the same ordinary subject on multiple nodes causes a conflict.

To select one remote host, use `astral host NAME LABEL_OR_PEER`. The
label must be unambiguous. The selection survives registry refresh and
restart. The selected peer still needs current hosting rights. Use
`astral host NAME ''` to restore automatic placement before declaring
that subject locally.

Each host owns an independent journal. Work accepted by an offline host
waits for that host. Work queues have no replication or global ordering.
A lost response can lead to duplicate delivery on another host. Persistent
boards can opt into a [passive mirror](boards.md#mirror-one-board).

## Run a standalone worker

If the caller manages its own signing key, follow
[Bring your own Astral signing key](authority.md#bring-your-own-astral-signing-key).
The following example uses an issuer-generated key.

Start the [loopback desk](circles.md) with `--listed` added to `up`.
Set `addr` to the entire address after `Listening`, including the PeerId.
The desk needs Astral hosting rights and must host the queue itself.
Use a new key file in the private test directory.

```sh
root="$lab/desk"
jobs=subject:queues/standalone
"$bin" astral --state "$root" subject "$jobs" --delivery shared
"$bin" circle grant new --state "$root" --res "$jobs" --verbs claim \
    --out "$lab/worker.key" --gate "$addr"
"$bin" astral --state "$root" append "$jobs" 'hello' --id job3 --reply
```

On the worker, the binary and the private key file are sufficient.
The example uses the same machine. For another machine use a reachable
gate address and transfer the key privately.

```sh
"$bin" astral worker --key "$lab/worker.key" claim "$jobs" --wait-s 5
"$bin" astral worker --key "$lab/worker.key" complete "$jobs" job3 'done'
```

Collect the result on the desk with
`"$bin" astral --state "$root" outcome "$jobs" job3`, then release it.
Each worker invocation uses a new transport identity. The grant key
identifies the claimant across invocations. A wait followed by a claim
uses the same connection and signs each operation. The gate caches up
to eight proofs per worker connection and discards them on disconnect.
The gate checks current authority again on each use. `status --state DIR`
lists active worker transport IDs under `grantees`.

Use `--gate MULTIADDR` to override the addresses in the key file. Repeat
the flag to try multiple addresses until connected. Check the gate's
PeerId before sending work. A failed operation on a connected gate is
returned to the caller. The worker never forwards to another host.
Standalone commands include `board-read`, `board-commit`, `claim`, `wait`, `ack`, `complete`, `heartbeat`
and one-way `append`. Use `-` for standard input with `append` or
`complete`. Publishing requires a grant with `publish`.

## Monitor a runner

Use an ordinary inbox such as `subject:runner` for a monitored entity.
Host the watcher queue before starting heartbeats. Run the following on
a device with the appropriate rights.

```sh
"$bin" astral --state "$root" subject subject:runner
"$bin" astral --state "$root" subject subject:parent --accepts system
"$bin" astral --state "$root" watch runner subject:parent
"$bin" astral --state "$root" heartbeat runner --ttl-s 5
"$bin" astral --state "$root" wait subject:parent --timeout-s 10
"$bin" astral --state "$root" claim subject:parent --consumer supervisor
```

A heartbeat uses `claim` on the entity inbox. Watching uses `read`.
The first lapse produces `death-runner-1`. Subsequent heartbeats after a
lapse start a new generation. The host checks the watcher's proof again
at lapse and queues the notice with the generation update. Registers
and monitors follow a single inbox host. With no known inbox they are
local.

## Delivery and recovery

- With `--delivery shared`, distinct workers can lease different events.
  With `exclusive` (the default), the current consumer keeps the queue
  while its leases are active. Claims default to 30 seconds and cap at
  ten minutes. Repeating a claim with the same principal and consumer
  can return the same work. For a remote claim the native daemon retries
  one transport failure on the same host within the original eight-second
  budget. An explicit refusal ends that attempt. Multiple hosts can return
  a partial batch. Use stable event IDs and idempotent effects.
- A claim-only worker can acknowledge or complete its own live work.
  The host checks the worker signature and stores the reply, acknowledges
  the job and removes its lease in one transaction. Only the publisher
  can collect the result. Collection verifies the reply and checks the
  original claim authority against the latest roster.
- `astral wait` waits for pending mail. `astral status` reports hosted
  subjects, pending events, retained calls and current leases. Use
  `astral set register:jobs/state ready` and `astral get register:jobs/state`
  for a latest-value cell.
- `subject --max-events N` caps lifetime appends, including acknowledged
  events. `--idle-s N` expires the entire idle journal. Both default to
  unlimited. `drain NAME` stops new appends while existing work finishes.
  `drain NAME --off` resumes appends. `remove NAME` deletes that local
  subject including pending work, calls and cursors.
- Operator reads include acknowledged events. Use `astral read NAME
  --cursor audit --n 50` to read a page. After processing it, pass the
  returned `after` number to `astral cursor NAME audit NUMBER`. Advances
  are monotonic. This explicit read cursor is a Rust extension.

## Connect a client

Use the node workspace for Rust's `--state` and its `store/astral`
subdirectory for the SDK. For example, with `root` and `key` set to
the workspace and the worker key paths in Python, a worker can use

```python
from pathlib import Path
from aethera import Event, Fabric

jobs = Fabric(queue_state=Path(root) / "store/astral", key=key).queue("jobs")
for claim in jobs.claim(consumer="python"):
    jobs.complete(claim.event.id, Event(kind="result", source="python", content="done"))
```

The Unix socket is `store/astral/control.sock` (0600). The private
workspace is one trusted operator domain. Processes with unrestricted
socket access can act as the device. Keep the worker seed private and
use [scoped credentials](authority.md) for signed requests. For SDK
clients keep the full socket path below 100 bytes. SQLite runs on a
separate thread with a write-ahead log and full synchronization.
Keep the entire directory together. The Go Pebble store is separate.

## Verify with disposable state

`tests/interop/run.sh` includes the Go control client tests. With the
sibling Python SDK and its auth dependencies installed, run

```sh
cargo build --locked
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=../fabric-py/src python3 tests/interop/astral.py
```

The Python lab injects a failed acknowledgment and kills its own test
daemon after a successful commit. It checks atomic rollback, recovered
replies, durable read positions and both directions of signed delivery.
A second node loses its cached placement while connected, recovers it
through registry refresh and completes a signed SDK call.
