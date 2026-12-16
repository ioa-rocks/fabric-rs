# Catch up on an Astral board

By default a board is a durable, ordered subject on one Rust host. Each reader
can return after a disconnect and resume independently. Publishing uses
ordinary Astral append and its device outbox. Reads and commits require
a Rust build supporting boards on both ends.

For a fresh experimental board that can survive one host stopping, see
[three listed gates](#replicate-a-board-on-three-listed-gates).

## Try it with two devices

Start the [loopback circle](circles.md#enroll-two-devices-on-loopback).
In a third terminal set `lab` to that workspace directory and run

```sh
bin=./target/debug/fabric-rs
board=subject:project
desk() { "$bin" astral --state "$lab/desk" "$@"; }
leaf() { "$bin" astral --state "$lab/leaf" "$@"; }

desk subject "$board" --delivery board --accepts message
desk append "$board" "First draft" --kind message --id draft-1
leaf status
```

Wait until the desk appears under `placements` for the subject. Pin the
desk before using the board. This keeps the leaf on the chosen journal
if a second host advertises the same subject.

```sh
leaf host "$board" desk
leaf board-read "$board" --cursor timeline --n 20
```

The response contains `journal`, `after` and `posts`. Repeat the read
and the first draft appears again. Set `journal` and `after` to the
values from the page. Once you've saved the posts, commit the page.

```sh
leaf board-commit "$board" "$journal" "$after" --cursor timeline
leaf board-read "$board" --cursor timeline --journal "$journal"
desk board-read "$board" --cursor timeline
```

The leaf now sees an empty page. The desk sees the first draft even
though both readers use the label `timeline`. The host stores a position
per board, authenticated principal and label. Multiple devices using
the same worker key and label share that position. Use distinct labels
for independent consumers. Use a stable label of 1–128 bytes. A principal
can commit up to 64 distinct labels per board.

## Use the Rust client

The workspace crate `fabric-client` uses the local daemon's Unix socket.
The following code runs with the device's permissions.

```rust
use fabric_client::{Client, Publication};

async fn example(client: &Client) -> anyhow::Result<()> {
    let board = "subject:project";
    let receipt = client.publish(board, &Publication {
        id: "review-1",
        kind: "message",
        content: "Ready for review",
        ..Default::default()
    }).await?;
    if receipt.parked {
        println!("Waiting for the host");
        return Ok(());
    }
    let mut reader = client.board_reader(board, "timeline");
    let page = reader.read(50).await?;
    for post in &page.posts {
        println!("{} {}", post.author, post.content);
    }
    // In a real application persist the journal ID and posts first.
    reader.commit(&page).await?;
    Ok(())
}
```

Resume with `client.board_reader(board, "timeline").with_journal(saved_id)`.
A removed or expired board gets a new random journal ID if re-created.
A mismatched ID fails with a conflict. Decide explicitly whether to start
a new local history. The client remembers the journal ID across reads
within one reader instance.

## Delivery and authority

For a hosted inbox, [delegate publisher management for one board](authority.md#delegate-publisher-management-for-one-board).
This lets a tenant control individual publishers without an admission.

- Declare a fresh subject. You cannot convert a work queue to a board
  or a board to a queue. Boards reject spread, claims and awaited calls.
  `status` shows `last_seq` and zero pending jobs. The original `read` and
  `cursor` commands remain local queue operations.
- `publish` allows append. `read` allows board reads and commits for
  that principal. These are the existing subject permissions. A full
  circle admission normally includes both. Review wildcard grants before
  posting. A [standalone worker](astral.md#run-a-standalone-worker)
  with a subject-specific read grant can use `board-read` and
  `board-commit` through a listed host without joining the circle.
- The host authenticates the author. Order by the host-assigned `seq`.
  The source label and timestamp are display metadata. Trust the host
  with the plaintext and authorship record. This version provides no
  application encryption or independently verifiable post signatures.
  Only enable [mirroring](#mirror-one-board) on another trusted device.
- Retry with the same stable event ID and payload. The host returns
  `fresh: false` for a duplicate and rejects a conflicting author or
  payload. A parked event is still on the publishing device. The outbox
  routes by subject name. Avoid reusing names with pending sends.
- Read 1–256 posts per request. Pages also stop before the 256 KiB
  wire limit. Read until the page is empty. A short page can have a
  successor. Pass `--journal` with a nonzero `--after` to read ahead
  without committing. Reads start after the greater of the supplied
  and committed positions. Commits never rewind and cannot exceed the
  current end. Apply posts idempotently by journal and sequence number.
  A user's last-seen marker belongs in application state.
- `payload_ref` is application data. A Vault file needs separate rights,
  a reachable replica and a digest check. A post acknowledgment says
  nothing about file custody. A mutable object can change after posting.

## Mirror one board

The experimental Rust mirror keeps a passive copy on one other device.
The original writer still orders all posts and serves all reads. A
successful append promises a local commit. Check confirmation separately
before assuming the second machine has a copy. Keep independent backups.
For a cooperative transfer see [move a board](#move-a-board).

Use two trusted Rust members in the same circle. Each needs Astral
enabled and current `host` and `read` rights on this subject. A gate
with only hosting rights cannot participate. Both operators must opt in.
The mirror can inspect all board data including reader identifiers and
active publisher withdrawals. An ordinary board carries plaintext.
Application-encrypted posts retain their ciphertext. Vault files and
application keys stay outside the transfer.

Continue the two-device example above. Set `leaf_peer` to the full
PeerId at the end of the leaf's listening address. On the desk run

```sh
desk mirror send "$board" "$leaf_peer"
```

Verify the reported `source` against the desk's PeerId and the first
32 characters of `session` against the board's journal ID. On the leaf
set `desk_peer` and `session` to these verified values, then run

```sh
leaf mirror receive "$board" "$desk_peer" "$session"
leaf mirror status "$board"
desk mirror status "$board"
```

The writer snapshots board settings, ordered posts, cursors and
unexpired withdrawals in one transaction. Later changes follow in the
same feed. `snapshot_complete` on the leaf means the initial copy finished.
Compare `local` with `confirmed` on the desk for current progress. These
count changes, including cursor commits and withdrawals. The writer
discards confirmed log entries while retaining a checkpoint. The leaf
keeps the projected records and its checkpoint. Disconnects resume
automatically. Inspect `last_error` on both devices if progress stops.

Use `--bytes` on either enrollment command to set a local limit from
4096 through 67108864. The desk defaults to 16 MiB of unconfirmed log
including framing. The initial snapshot must fit. Enrollment holds the
journal writer during this scan, so schedule large copies accordingly.
The leaf defaults to 64 MiB of encoded records. Allow extra disk space
for indexes, keys, SQLite pages, temporary changes and WAL growth.

**A full writer log blocks further board changes, including withdrawals.**
A full receiver rolls back the page, so the writer can eventually fill
too. Restore connectivity or drop the writer session and retry the
blocked operation. For a new snapshot or a different budget, remove
both local configurations and start again with a fresh session. A stale
or divergent checkpoint cannot silently reset a copy.

```sh
desk mirror drop "$board" "$session"
leaf mirror drop "$board" "$session"
```

The first command deletes the pending log and preserves the source board.
The second deletes the passive copy. Neither command deletes anything
on the other device. A passive copy never advertises the board and
cannot become a local subject while enrolled. Drop the writer session
before removing a board or enabling idle expiry. Work queues and
idle-expiring boards cannot enroll.

## Move a board

Use disposable hosts running the same Rust build. A planned move requires
both operators and an intact source. Only try it with applications that
can authenticate a change of PeerId. The original journal, posts,
deduplication IDs, cursors, settings and unexpired publisher withdrawals
move together. Device outboxes, circle secrets and Vault data stay put.

Follow [mirror one board](#mirror-one-board) up to the status checks.
Keep the session enrolled. Pause publishers, readers that commit cursors
and administrative changes. Wait until the desk reports `local` equal
to `confirmed` and the leaf reports `snapshot_complete`. Verify both
PeerIds, the session and the journal. Synchronize the clocks. Allow
space for the live copy alongside the mirror and SQLite WAL.

1. On the leaf, clear any previous selection of the desk as remote
   writer. Check that the board can be reconstructed. Pass the returned
   `ready` string to the desk operator.

   ```sh
   leaf host "$board" ""
   leaf mirror prepare "$board" "$session"
   ```

2. **The next command permanently retires the desk as writer for this
   subject.** It compares the signed checkpoint, reconstructed state
   and circle authority. A disagreement leaves the desk serving.
   Resolve the discrepancy and prepare again. On success, save the
   returned `receipt` and give it to the leaf operator.

   ```sh
   desk mirror fence "$board" "$session" "$ready"
   ```

3. On the leaf, activate the verified board. Compare the returned
   journal with the original and point clients at the new peer.

   ```sh
   leaf mirror promote "$board" "$session" "$receipt"
   leaf board-read "$board" --journal "$journal" --cursor check --n 1
   ```

If a reply is lost, repeat the same command with the original inputs.
The desk retains its fenced data. Keep the leaf's session and receipt
through promotion. Dropping the copy after fencing can strand the
board. Both endpoints must retain live host and read authority.
There is a service gap between fencing and promotion.

The fence lives in the source database. Never start a pre-fence
snapshot, an older binary that ignores fences, or a second copy of
the original writer on this network. This trial assumes cooperative
operators. It cannot automatically recover from a lost writer.

## Back up the journal

The Rust daemon stores Astral in `store/astral/journal.sqlite` under
the selected circle workspace. SQLite runs in WAL mode with
`synchronous=FULL`. A host receipt follows the append transaction.
Independent readers retain their cursors across restarts. Acknowledging
one page leaves the posts available to other readers. Removing the
subject or configuring idle expiry can still erase it.

As the local operator, choose a new path in a private directory outside
the live journal. Add `--in-circle LABEL` for a secondary circle.

```sh
install -d -m 700 "$HOME/fabric-backups"
./target/debug/fabric-rs astral --state "$lab/desk" backup \
    "$HOME/fabric-backups/desk-$(date -u +%Y%m%dT%H%M%SZ).sqlite"
```

The [SQLite backup API](https://sqlite.org/backup.html) takes a consistent
snapshot with the daemon running. Copying just the live main file can
miss committed WAL pages. Expect extra disk use for the copy and WAL
growth while the snapshot holds a read transaction. The command checks
database integrity and foreign keys, syncs the standalone file and
publishes it with mode 0600. Existing destinations are refused.

Protect the whole file. It includes every hosted subject in this workspace,
queue contents, outbox, placements, cursors, publisher withdrawals and
any mirror sessions, logs and passive copies.
It is unencrypted. Device identity, circle files, Vault content and client
profiles need their own protection. Move verified copies to separate
storage for disk failure recovery.

### Recovery boundary

The [restore test](../tests/boards.rs) stops an isolated node, sets
aside its entire Astral directory including sidecars and starts the same
identity with only the snapshot as `journal.sqlite` in a fresh 0700
directory. It checks the saved position, journal and retry handling.
Rehearse offline, isolated from peers. Never mix an old WAL with a
restored main file or bring up duplicate device identities.

A snapshot can predate accepted posts, revoked rights or completed jobs.
Before reconnecting, reconcile the latest log, credentials, withdrawals
and queued side effects. A stale journal can reuse sequence numbers
under its original ID. Where continuity cannot be established, provision
a fresh board, fresh grants and a new application group. Restoring an
older MLS client profile can also roll back its sending keys. There is
no automatic failover. Reconcile mirror sessions before reconnecting.

## Verify

Run `cargo test --locked --test boards`. The tests start temporary Rust
nodes on loopback without TUN. They cover independent readers, host and
reader restarts, offline publication, bounded pages, revoked grants,
queue isolation and a file handoff after the sender disconnects.

## Replicate a board on three listed gates

Use disposable Rust nodes and synthetic data. Run the complete loopback
trial with `cargo test --locked -p fabric-rs --test boards ordered_survives`.
The [test](../tests/boards/ordered.rs) provisions a circle, signs a
placement, starts three daemons and uses independent worker keys. Vault
and TUN are off. Only the voters need circle membership.

For a manual experiment choose a **fresh subject** and three reachable
listed gates in one circle. Give each host Astral read and host rights.
Use stable direct TCP or QUIC addresses ending in `/p2p/PeerId`. Pin the
other two gates on each voter so the remaining pair can connect without
the first. Use the original circle signer on the owner machine.

```sh
bin=./target/debug/fabric-rs
board=subject:project
"$bin" circle --state "$owner" grant placement --subject "$board" \
    --gate "$gate_a" --gate "$gate_b" --gate "$gate_c" \
    --accepts message --out placement.cbor --passphrase-file "$pass"
```

Save the printed journal ID. Distribute the same signed file to each
operator and worker. It contains addresses and the subject, so treat it
as private routing information. Each operator installs it once with
their daemon stopped, then starts the listed gate.

```sh
"$bin" circle --state "$voter" grant install-placement placement.cbor
"$bin" up --state "$voter" --no-tun --no-vault --listed
```

Issue ordinary subject read and publish grants to the client's transport
DID. Supply the issuer DID independently. Use a stable ID across retries
of the same post, including after a timeout with unknown outcome.

```sh
board_worker() {
    grant_file=$1
    shift
    "$bin" astral worker --identity identity.key --issuer "$issuer" \
        --grant "$grant_file" --placement placement.cbor "$@"
}
board_worker publish.cbor append "$board" hello --kind message --id post-1
board_worker read.cbor board-read "$board" --journal "$journal"
board_worker read.cbor board-commit "$board" "$journal" 1
```

A client can additionally pin the exact bytes with `--placement-hash`
and a BLAKE3 hex digest. The first allowed operation can trigger an
election. With the first host stopped, a worker follows hints only within
the signed set and can request another election. Every current read and
write needs a majority. An isolated voter refuses service. Board-local
publisher withdrawals and cursor updates follow the same log as posts.
Voters compare their known circle revocations and key history when
voting. Two voters can still be unaware of a recent circle revocation.

The experiment supports one fixed board per voter workspace and four
worker operations, including `board-withdraw`. Ordinary subject discovery,
local publishing, mirrors, and `astral backup` use the separate ordinary
journal. Preserve each voter's entire `store/astral/ordered.sqlite` state
including SQLite sidecars. Never roll back, clone or recreate a voter
from an older snapshot. There is no safe disk replacement, key rotation,
automatic log compaction, or voter reconfiguration yet. The model assumes
trusted hosts with intact disks. Long catch-up or contention can require
retries. A majority does not protect against dishonest hosts.
