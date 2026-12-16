# Use Vault

Start in the [two-device lab](circles.md) with the owner workspace
`$lab/desk`. Local object commands also work with the node stopped.
Use a fresh Rust workspace. Rust keeps its own SQLite catalog and
BLAKE3 content under `$lab/desk/store/vault`. It never needs the Go
installation's Vault directory.

Review [device participation](participation.md#vault-rules) before
connecting to a circle administered by someone else. The local access
rule limits both the online node and offline CLI. Bucket listings
include the local `participation` level alongside placement.

## Store and recover a file

Run these commands in a shell with `lab` set to the lab directory.
Creation and policy changes prompt for the circle owner's passphrase.
Only the CLI unlocks the owner key. The daemon verifies signatures.

```sh
bin=./target/debug/fabric-rs
bucket() { "$bin" bucket --state "$lab/desk" "$@"; }
bucket create docs
bucket policy docs set trash_days=30 version_days=7
printf 'first edition\n' | bucket put docs - --name notes --tag draft
bucket ls docs --tag draft
bucket get docs notes --range 0-4
printf 'second edition\n' > "$lab/revised"
bucket replace docs notes "$lab/revised"
bucket versions docs notes
bucket rm docs notes
bucket trash docs
bucket restore docs notes
bucket get docs notes -o "$lab/restored"
cmp "$lab/revised" "$lab/restored"
bucket project docs "$lab/snapshot"
cmp "$lab/revised" "$lab/snapshot/notes"
```

Use `bucket revert docs notes HASH` with the first eight or more
characters of a unique hash from `versions` to restore earlier content.
Names may repeat. Use a unique ID prefix of at least eight characters
to select a specific object. `bucket signed docs` prints the original
signed CBOR records in base64.

Full CLI downloads check the BLAKE3 digest. With `-o`, verification
finishes before publication and an existing file is never replaced.
Standard output streams immediately, so check the exit status before
using the bytes. The CLI checks the length of a partial read. The daemon
verifies each group it downloads. Ranges include both endpoints.

## Export a directory

`bucket project docs DIRECTORY` makes a one-time snapshot of files held
locally. Use a new or empty directory. The count includes directories
and links. Missing file content is skipped. Choose a full placement and
check the held count first if you want all files.

Vault copies and verifies each file in a private staging directory, then
publishes the snapshot by rename. Regular files have write bits removed.
Executable bits and recorded modification times are preserved. An edit
to a copy leaves the original unchanged. Absolute symlink targets, loops
and links that escape through other links abort the export.

When two objects share a path, the older creation keeps the name.
Different content gets a conflict name. Identical primary content
appears once, with both IDs and tag sets still available through
`bucket ls`. Use the ID to rename a distinct object. `bucket resolve`
applies to concurrent revisions of a single object.

## Local operation

The CLI uses the private HTTP v0 socket at `store/vault/control.sock`.
When the socket is absent or stale it takes an exclusive lock and runs
the same handlers in process with the saved circle ledger. Use
`up --no-vault` to omit the Vault server. The Go client can use the
socket directly with a short workspace path.

Placement controls local writes and downloads.

| Command | Local edits with write access | When bytes arrive |
| --- | --- | --- |
| `bucket place docs none` | No | On read |
| `bucket place docs cache` | Yes | On read or local write |
| `bucket place docs full` | Yes | Automatically for every live head, including conflicts |

All three modes keep previously downloaded files by default.
Switching to `full` starts a scan for missing files. The daemon checks
again on connection, after edits and every 30 seconds. It fetches up to three files in the
background.

## Sync a working directory

Start `up` for the owner workspace and use the `bucket` shell function
from [the first exercise](#store-and-recover-a-file). Start with a fresh
directory outside the workspace. Vault imports existing files and shares
them with authorized peers as soon as you declare the folder.

```sh
mkdir "$lab/working"
printf 'local draft\n' > "$lab/working/draft"
bucket place docs folder "$lab/working"
cmp "$lab/revised" "$lab/working/notes"
bucket get docs draft -o "$lab/check-draft"
cmp "$lab/working/draft" "$lab/check-draft"
printf 'edited on disk\n' > "$lab/working/draft"
bucket place docs --rescan
bucket status
bucket ls docs
```

Folder placement needs sync, blob and write access. It selects full
replication, clears any cache limit and keeps the existing blob root.
Choose that root separately before declaring a folder. Allow disk space
for the working files and a verified copy of each distinct blob. This
lets peers read a stable version during edits and makes it possible to
restore files after rejecting a held deletion.

Linux directory watches trigger a scan after a two-second delay. An
hourly walk covers missed notifications. If watches are unavailable,
the interval drops to a minute. The daemon also checks on startup,
catalog updates and completed downloads. `bucket status` includes the
last scan, ignored entries, excluded repositories, outstanding transfers,
conflicts, held deletions and the most recent error. Check status after
any scan failure. The declaration stays active and the daemon retries.

Keep the `.vault-folder` marker in place. A missing or mismatched marker
stops reconciliation, even when the empty mount point still exists.
Reconnect the original volume to resume. Vault skips nested Git
repositories by default and applies the signed ignore and symlink rules.
It records links without following them. Incoming links that are absolute,
escape the directory or traverse another link are refused.

When different files meet at one name, inspect both copies before
cleaning up. Removing a conflict copy of the same object resolves the
observed versions in favor of the primary file. Editing the copy gives
it its own object ID. For distinct objects with a shared path, use their
IDs to rename them. See [review disconnected changes](#review-disconnected-changes)
for the bulk-deletion controls.

`bucket scrub` reports working files whose bytes changed under the same
inode, size and modification time. It leaves them in place. Inspect them
before choosing which version to keep. To detach, run `bucket place docs
full` or select another regular placement. The directory and marker
remain on disk.

## Mount a bucket on Linux

Run `up` with access to `/dev/fuse` and `fusermount3`. The Linux tests
used FUSE 3.18.2. The helper must support automatic unmount for an
owner-only filesystem. Choose a new or empty directory outside the
workspace, managed storage, folder replicas and other mounts. Use the
`bucket` shell function from [the first exercise](#store-and-recover-a-file).

```sh
bucket mount docs "$lab/view"
bucket mount
cmp "$lab/revised" "$lab/view/notes"
bucket unmount "$lab/view"
bucket mount docs "$lab/view" --write
printf 'from the mount\n' > "$lab/view/example"
cat "$lab/view/example"
bucket unmount "$lab/view"
bucket get docs example -o "$lab/check-example"
printf 'from the mount\n' | cmp - "$lab/check-example"
```

The default mount is read-only. Add `--write` on a full or cache
placement. Remove all writable mounts before switching to `none`.
The daemon restores declarations after restart and checks for dropped
mounts every five seconds. `bucket mount` lists the mode, active state
and last startup error. If the directory disappears or acquires files
during downtime, restore the original empty directory or remove the
declaration with `bucket unmount`. An external unmount alone leaves
the declaration active.

The mounted tree includes implicit directories, explicit empty ones,
safe relative symlinks and conflict copies. An open reader requests
verified ranges and stays on its selected revision. If that revision
leaves the live heads, reopen the file. Deleting a concurrent revision's
conflict copy keeps the primary version. To keep both, copy the secondary
version to a new file before resolving it.

A writable open stages the file in the workspace. Editing an existing
file without truncation first fetches its entire contents. Only one
writer per file may use a mount at a time. Close writers before renaming
their paths. An editor can rename a closed temporary file over a document
and retain the document's ID, tags and earlier versions.

Use `fsync` for confirmation that Vault published the bytes. Closing a
duplicated descriptor checks access and syncs the local staging file.
The final release publishes remaining edits. Linux can discard errors
from release. After an interrupted or rejected save, inspect
`store/vault/mount/unpublished/` in the device workspace for a file
prefixed with the original name. Compare it with the current version
before copying it back or removing it.

## Choose a disk

Use `bucket place docs full --at /mnt/array/vault` to select a disk.
Use `bucket place docs cache --at default` to switch back to the
workspace store. A change between cache and full keeps the selected
root unless you specify `--at`. Switching to none clears the selection.

`bucket place docs` shows the configured `root`, actual `storage`
directory and `storage_available`. The first selection creates a
private `.fabric-rs-<workspace token>/blobs` subtree. Existing files
outside this subtree are left alone. A missing disk refuses uploads
and downloads even if an empty mount point remains. Reconnect the
disk to resume. A root switch during an upload aborts publication.

The selected disk receives new writes, including partial downloads.
A complete file on any currently selected disk or the default store
can satisfy a read. Selecting a new disk never moves old files.
When no bucket names a disk its files stay there and become accessible
again when a bucket selects it. Whole-store scrub needs every configured
disk. Reclaim and cache cleanup visit available stores.

## See other devices

Use `bucket status` to see connected members. The `shared` field
comes from the local ledger. A Vault peer reports its version and
circle names on `/vault/hello/1`.

Use `bucket list` or `bucket place docs` to see the last placement
reported by each peer. The first listing starts a background refresh.
Repeat it after a few seconds. For each shared bucket, compare
`files` with `held` to see how many files have local content on
that device. The peer's `mode` is empty for an unplaced bucket.
`at` gives the reply time in Unix nanoseconds. When a member goes
offline, `connected` becomes false and the running daemon keeps its
last report in memory.

Peers exchange counts and budgets over `/vault/place/1` only for
buckets both may sync. Private storage paths stay local. Placement
reports are for display. Cache eviction makes a separate live query.

## Limit a cache

Use `bucket place docs cache --keep 20G` to give this device a budget
of 20 GiB for this bucket. Fractional units such as `1.5G` work too.
Use `bucket place docs cache --keep none` to remove the limit. Switching
to another placement clears it. Repeating `place docs cache` keeps it.

Inspect `bucket place docs` or `bucket list` after the next pass.
`keep` is the budget in bytes. `cache_bytes` is the last count of held
bytes charged to this cache. `cache_unconfirmed` counts candidates kept
over budget because no connected full holder confirmed a copy.

The daemon checks every ten minutes and after placement changes,
connections and completed transfers. It starts with the least recently
read content, using arrival time for unread files. It skips active reads
and files read locally in the last 30 minutes. Other full placements,
unlimited caches and recently read files in other caches protect shared
bytes and exclude them from the count. The budget can be exceeded.
Every removal needs a fresh positive reply from a full holder. Partial
downloads do not count against this budget. The daemon removes
unused partials after seven days.

## Check storage and reclaim space

```sh
bucket status
bucket scrub docs
bucket reclaim --dry-run
```

Omit the bucket name from `scrub` to check all buckets. Scrub moves
hash mismatches into `blobs/corrupt`. Uploading the original bytes
again repairs every reference to that hash and clears quarantine.
On a running node, `full` also requests missing live content from
connected peers after scrub. For other placements, read the file to
trigger a fresh download. Repair requires an authorized peer with a
good copy.

Review the dry run before running `bucket reclaim`. It removes
unretained content after an hour of grace and checks all buckets that
share the store. Trash defaults to 30 days. Negative `trash_days`
keeps deleted content indefinitely. A zero `version_days` follows
trash retention, and `version_days=off` removes the protection for
superseded versions. Version age starts on local replacement.

While `up` runs, Vault reclaims unretained files hourly and checks
whether the 30-day whole-store scrub is due. The background scrub
pauses after each file for as long as it spent checking that file.
After a restart it resumes from the last saved hash prefix on the
next hourly check. `bucket status` reports the last whole-store
completion in Unix nanoseconds, the next prefix, whether a check is
running and the number of quarantined files. A manual scrub runs at
full speed. A bucket-specific scrub leaves the whole-store schedule
unchanged.

## Serve content to a peer

With Vault enabled, `up` accepts `/vault/blob/3` for checked ranges,
`/vault/blob/2` for whole files and `/vault/hold/1` for holder queries.
The remote device must have authenticated to Fabric. Both devices need
blob access to the named bucket. A peer needs the full bucket ID and
the hash of a current head. A retained old version alone cannot be
downloaded through these protocols.

The first range request hashes the file and stores a Bao tree in
`store/vault/outboard`. Further reads use the tree and the 16 KiB groups
that intersect the requested interval. The receiver verifies each group
against the blob ID. Quarantine and reclaim discard the cached tree.

A holder reply reports which requested hashes the bucket retains and
the device holds. Only a full placement promises to keep them. A holder
check does not verify bytes on disk. Use scrub to check integrity.

The Go test `TestVaultPeerReads` supplies the ID and hashes directly to
a disposable peer. `TestVaultSync` runs an actual Go Vault daemon that
discovers a Rust bucket and reads its content.

## Exchange metadata

Leave both nodes in the [circle lab](circles.md) running. After the
local walkthrough, check the new bucket from the leaf and edit its tags.

```sh
"$bin" bucket --state "$lab/leaf" list
"$bin" bucket --state "$lab/leaf" ls docs
"$bin" bucket --state "$lab/leaf" place docs cache
"$bin" bucket --state "$lab/leaf" tag docs notes --add reviewed
"$bin" bucket --state "$lab/leaf" get docs notes -o "$lab/from-peer"
cmp "$lab/revised" "$lab/from-peer"
"$bin" bucket --state "$lab/leaf" place docs full
```

On the owner, run `bucket ls docs --tag reviewed` after the exchange.
Newly discovered buckets start in `none`. Allow a moment for names,
tags and current revisions to arrive before running the leaf commands.
The comparison checks the bytes the leaf fetched from the owner.

Devices exchange snapshots over `/vault/sync/2` on authenticated
connections, after writes and every 30 seconds. Both devices need
`sync` on a bucket to exchange it. A sender also needs `write` for its
object edits to be accepted. Owner signatures authorize the catalog
and policy. Rust accepts location hints only from the device reporting
its own copies. Snapshots are limited to 32 MiB. Each bucket is applied
in its own transaction.

## Resume a download

Repeat the original `get` after reconnecting. A range read starts at
the 16 KiB group containing its first byte and fetches up to 1 MiB.
Sequential reads grow that window to 8 MiB. The daemon checks each
group against the BLAKE3 root before saving it. Only peers that lack
the range protocol trigger a whole-file download via `/vault/blob/2`.

The sparse file in `blobs/partial` and its checksummed `.map` survive
restart. Two readers of the same hash share the file. Offline reads
can use saved groups but fail on a gap. The map records which groups
were verified when received. Local disk damage can still affect a
partial read. When the last gap closes, the daemon hashes the whole
file before moving it into the blob store. A mismatch discards the
partial so the next request can start fresh.

## Review disconnected changes

`bucket conflicts docs` lists concurrent live heads with the same object
ID. Each device displays the same winner. `bucket resolve docs ID` keeps
that winner and supersedes all observed heads. Check the listed versions
before resolving.

`bucket held docs` lists proposed deletions that are awaiting review.
The default threshold requires at least 20 deletions and 5 percent of
live objects. The ten-minute count survives restarts. Earlier deletions
below the threshold are already in trash. After reviewing the list,
`bucket held docs reject` keeps the files and sends the decision back to
the deleting peer. `bucket held docs accept` confirms the deletions.
Both apply to the entire held set and require a writable placement.

## Recover Vault signatures

After [owner rotation](circles.md#rotate-the-owner-key), the bucket ID
and the circle DID stay fixed. A genesis has a creation time. A v0
policy has no signing time. After a clean handover a peer can keep using
an exact policy it already accepted. A peer seeing it for the first
time needs a current signature. Publish a new policy revision or approve
a review to refresh both signatures. Go Vault verifies against the
original key and cannot verify records signed by a successor.

A compromise blocks buckets that depend on the compromised signer.
The catalog hides them and reclaim refuses to run. Keep the local data.
List pending reviews on the owner device, including any clean rotations.

```sh
"$bin" bucket recover --state "$lab/desk"
```

Compare the signer, genesis, bucket ID and **every policy setting**
with a trusted independent record. A compromised key could have signed
unwanted settings. Only if you intend to adopt the displayed records,
copy that entry's full digest into the following command.

```sh
"$bin" bucket recover --state "$lab/desk" --approve DIGEST
```

The CLI signs the same genesis and advances the policy version by one.
The daemon checks the review against the stored records and current
signer before replacing both signatures in one transaction. If the
review is stale, inspect the new output again. Objects and blobs stay
in place. Rust peers receive the updated signatures through sync.
