# Replication lab

The default experiment uses one writer and one passive mirror with
separate SQLite databases. A separate [ordered log trial](#three-voter-trial)
exercises abrupt loss of a writer.
The library uses rusqlite, BLAKE3, serde and anyhow. The Rust Astral daemon
uses it for [opt-in board mirrors](../../docs/boards.md#mirror-one-board)
and [three-gate boards](../../docs/boards.md#replicate-a-board-on-three-listed-gates).
The Vault adapter remains a local experiment.

## Try a lost acknowledgment

From the Fabric repository root, run the following commands. Each process
reopens its files. The example creates a new private temporary directory
and keeps it for inspection. Use synthetic messages.

```sh
cargo build --locked -p fabric-replica --example mirror
bin=./target/debug/examples/mirror
lab=$("$bin" init)
echo "$lab"
"$bin" "$lab" append "First note"
"$bin" "$lab" status
"$bin" "$lab" pull --lose-ack
"$bin" "$lab" status
"$bin" "$lab" pull
"$bin" "$lab" status
```

| After | Local revision | Mirror revision | Confirmed by writer |
|---|---:|---:|---:|
| Local commit | 1 | 0 | 0 |
| Mirror commits, reply lost | 1 | 1 | 0 |
| Empty page acknowledged | 1 | 1 | 1 |

The note appears once on each side. Append works with the mirror offline.
Each pull fetches one bounded page. Status audits both logs and displays
their projections, byte counts and last errors. Inspect
`writer/lab.sqlite` and `mirror/lab.sqlite` under the generated directory
with a SQLite viewer. The example retains up to 1 MiB of framed changes
on each side. Delete the temporary directory when finished.

## Tests

```sh
cargo test --locked -p fabric-replica -- --nocapture
cargo test --locked -p fabric-rs --lib replication -- --nocapture
```

- [Crash test](tests/crash.rs) exits without destructors at seven points.
  [History tests](tests/history.rs) cover a full mirror, rejected changes,
  stale or conflicting history, scope changes, corruption, framing and replay.
- [Board lab](../../src/astral/journal/replication/mod.rs) uses temporary
  Astral tables and synthetic authorized mutations. A post, publisher
  withdrawal and reader cursor move one feed through three revisions.
  The writer's unrelated outbox remains local. Two Fabric nodes with
  pinned PeerIds exchange the pages over TCP on loopback. The mirror
  closes its stream before acknowledging the withdrawal. Both stores
  reopen and reconcile over a new connection.
- [Vault lab](../../src/vault/store/sync/tests/replication.rs) replays
  two independent writers locally, in both orders, with duplicate pages.
  It checks bucket permissions, signed policy and local participation
  through Vault. Both file heads survive. A metadata-only mirror has
  neither file body. A device that declines the bucket rejects the page.

## Contract

Each feed binds a fully qualified resource, incarnation and origin. Local
configuration pins a single mirror, role and log budget. Authenticate the
transport peer separately and check current resource authorization on
both ends. Caller-supplied labels carry no authority.

1. Record opaque bytes with `Feed::record` inside the application's write
   transaction. Propagate any error to roll it back. Publish after commit.
2. Send the mirror's checkpoint to the writer. `page` verifies the prefix
   and returns at most 64 changes and 512 KiB. A single change can hold
   256 KiB. The lab format uses a version tag, fixed-width big-endian
   fields, a base checkpoint, a count and length-prefixed payloads with
   chained digests. Bound the frame length before allocating a buffer.
3. `receive` commits the projection and changes together. For stores
   managing their own transactions use `apply_in`, propagate every error
   and acknowledge only after the outer transaction commits. All projection
   effects must be transactional. Configure durable SQLite writes locally.
4. `confirm` checks the mirror and the offered endpoint. Keep local
   acceptance distinct from confirmed progress. An older mirror than
   the last confirmed revision requires explicit recovery.

5. Call `compact` in a transaction only when the application retains
   the corresponding state. The writer trims through its confirmed
   point and the mirror through its applied point. Both keep the base
   revision and digest. `resume` requires existing pins. `forget` removes
   the local feed and leaves application teardown to the caller.

The log budget includes record lengths and
digests, excluding application state, SQLite overhead and temporary WAL
growth. A full writer must roll back the local write. A full mirror stops
catch-up. Each application supplies its own bootstrap and recovery rules.

A checkpoint identifies a prefix. A peer can lie about storage or present
different histories to disconnected clients. The audit recomputes the
retained chain and byte accounting locally. It cannot prove freshness,
verify the application projection or prevent coordinated rollback.
Passive feeds have no automatic promotion, quorum or failover. The lab format is
experimental. Never point these examples at a real workspace.

## Three-voter trial

Run these from the repository root. No installed daemon or live state is
needed. The network protocol exists only in the test binary.

```sh
cargo test --locked -p fabric-replica ordered::tests
cargo test --locked -p fabric-rs --lib ordered_board -- --nocapture
```

The [ordered module](src/ordered/mod.rs) uses one instance of
[Basic Paxos](https://lamport.azurewebsites.net/pubs/paxos-simple.pdf)
per slot. A client tries a pinned list of hosts in order. Any reachable
voter can propose. It needs itself and one other voter for each operation.
There is no permanent leader, election timer or clock-based lease.

1. Pin the resource, incarnation and ordered set of three distinct peers.
   Create a new database once per voter. Resume that same voter on restart.
   Losing the database requires recovery. Never bootstrap an empty voter
   or restore an old snapshot under the same identity.
2. At the next slot, persist a fresh promise locally and request one from
   a peer. Check the previous checkpoint. Transfer missing decisions
   before voting. A long recovery can return a retry after bounded work.
3. Carry forward the highest accepted vote from that pair before consulting
   the application. Repeat until two fresh promises show an empty slot.
   This gives a current read point. The isolated voter cannot obtain it.
4. Plan a deterministic change from this view. Check authorization and
   request IDs here. The plan must have no side effects. After two durable
   acceptances the value is chosen. Install the log entry, advance the
   checkpoint and project into application tables in a single transaction.
   An application failure rolls that transaction back. It cannot cancel a
   chosen value. Fix the projection before resuming.
5. Notify the other voter. A missing reply can mean a committed operation.
   Retry the original ID and contents. The third replica catches up on
   demand when it participates. Local state alone can be stale.

The [storage tests](src/ordered/tests.rs) exit a child process with two
open databases after the second vote, before either projection. Recovery
uses one surviving vote and the previously uninvolved voter. The
[network trial](../../src/astral/journal/replication/ordered/mod.rs) runs
three Fabric hosts and one client in separate tasks on loopback. It stops
the first host, drops a response from the next, retries via the third,
then restarts and isolates the first before allowing it to catch up.

Limits include one resource per database, a single sequential test client,
trusted peers with intact durable storage, growing logs and no membership
changes. The test submits synthetic commands using the Astral schema.
Live grants, circle revocations, concurrent proposer progress, daemon
routing, signed client receipts and Messenger remain outside this trial.

## Replay a fault schedule

Run from the Fabric root. Seed 1 is a useful regression case. The default
unit tests run seeds 0–7. A failing schedule reports the seed, logical tick
and operations. Keep the same code revision to reproduce the schedule.

```sh
cargo test --locked -p fabric-replica --lib simulation
FABRIC_SEED=1 cargo test --locked -p fabric-replica --lib seeded_faults -- --nocapture
```

For a larger Linux run, put disposable SQLite databases on a writable
tmpfs to avoid thousands of disk syncs. The regular tests also exercise
file-backed temporary storage.

```sh
TMPDIR=/dev/shm FABRIC_SEED=0 FABRIC_RUNS=10000 cargo test --locked -p fabric-replica --lib seeded_faults -- --nocapture
```

The [scheduler](src/ordered/simulation/mod.rs) polls the real proposer
until its next RPC. It delays, drops, reorders and duplicates messages,
cuts one peer off and cancels proposals across database restarts.
Each RPC has its own correlation ID. The harness discards stale replies.
The [observer](src/ordered/simulation/history.rs) records a decision at
the second acceptance even if its reply disappears. It compares projected
prefixes, checkpoint digests and read freshness. Two synthetic publishers
race with withdrawal of one of them. After healing, replay must preserve
unique effects and converge across all three files.

The contention case models an endpoint that drops calls while proposing.
When all three start and retry together, every voter can be busy at once.
Three synchronized rounds returned nine retries. Independent delays of
1–18 logical ticks allowed all three commands to complete for eight tested
seeds. This is a client experiment. No daemon retry policy was changed.
The simulation skips sockets and disk failure during transactions. Use
the loopback and child-process tests above for those other boundaries.

## Check one position with TLA+

The optional [model](model/Ordered.tla) checks one predecessor, three
voters, two values and ballots 3–8. It models one remote promise per
attempt, delayed responses and durable votes. A higher ballot can race
an earlier acceptance. Lost messages are represented by steps that never
run. We check agreement and vote consistency. The ballot bound permits
terminal states. The model omits log replay, authorization and liveness.

Use the [TLA+ tools 1.8.0 release](https://github.com/tlaplus/tlaplus/releases/tag/v1.8.0)
and set `TLA_JAR` to the absolute path of `tla2tools.jar`. From the
Fabric root, run in a temporary directory to keep traces outside Git.

```sh
work=$(mktemp -d)
cp crates/fabric-replica/model/Ordered.{tla,cfg} "$work/"
cd "$work"
java -XX:+UseParallelGC -Xmx512m -cp "$TLA_JAR" tlc2.TLC -workers 1 Ordered
```

On 2026-12-16 TLC reported 434,628 distinct states with no violations.
As a negative control, change `Recover = TRUE` to `Recover = FALSE` in
the temporary config and rerun. TLC should violate `Agreement` because a
new proposer can ignore an earlier vote. In a disposable copy of the Rust
crate, ignoring prior votes also produced conflicting choices for slot 2
on seed 1. The unmodified voter passed seeds 0–9,999.

## Elect a coordinator on demand

The [coordinated variant](src/ordered/coordinator.rs) chooses who should
propose the next operation. It uses the same three durable voters and
per-slot prepare and accept rounds. The protocol does no election work
while the board is idle. The first request after an outage pays for
failure detection and a new election.

```sh
cargo test --locked -p fabric-replica --lib coordinator
cargo test --locked -p fabric-rs --lib elected_coordinator -- --nocapture
```

1. Pin the same resource, incarnation and ordered voter list everywhere.
   Start with a fresh placement. Its digest separates it from ordinary
   three-voter logs. Term zero means no winner yet.
2. Try the first pinned candidate on cold start. A campaign names the
   last observed term. Recover missing decisions and propose an election
   only if that term is still current. The chosen slot becomes the new
   term. Retrying an old campaign cannot displace a newer winner.
3. Route work to the elected voter. Followers can immediately suggest a
   route from local state. A hint may be stale. Even the coordinator
   must contact a majority and check the recovered election before
   planning a read or write. Application records bind the voter and term.
   Election slots do not generate application events. Keep timeline
   numbers separate from the physical log revision.
4. Retry a lost response with the same command ID. On continued failure
   ask the next pinned voter to campaign. An isolated former coordinator
   cannot serve alone. A returning voter learns missed decisions on demand.

The [libp2p test](../../src/astral/journal/replication/ordered/election.rs)
uses three concurrent streams and independent route caches on one test
client. It exercises cold start, a stopped host, an old campaign, a
returning coordinator, a lost reply, partitions and publisher withdrawal.
The harness queues up to 16 client streams and retries after 40 and
100 ms. Those are lab settings. The [storage tests](src/ordered/coordinator/tests.rs)
also race two candidates through a shared third voter and interrupt an
election after the second vote.

This is a routing experiment. A timeout can start an unnecessary election.
A majority still decides every slot. There is no exclusive time lease,
multi-slot fast path, or guarantee of progress under repeated contention.
The lab trusts pinned hosts and one test client. The separate
[daemon adapter](../../src/astral/peer/ordered/mod.rs) checks the real
request against the recovered journal through `campaign_if`. A denied
operation cannot install a new coordinator. The daemon requires a
circle-signed placement and explicit installation on each voter.
Election rate limits and contention under load remain open.
