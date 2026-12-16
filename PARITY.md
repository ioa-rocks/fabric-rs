# Backend parity

Baseline is the Linux Go Fabric node at `e1570bf`. The scope includes
the CLI and local APIs used by headless clients. The UI is out of scope.
A checked line names the test or operational evidence behind it.
Open lines can have working parts. Split them as those parts land.

See the [CLI comparison](docs/go-cli.md) for command names, selection
and state handling. The system swap exercises connectivity with fresh
identities. It does not establish that an existing Go application store
can be opened in place. In particular, Go Vault cannot validate a
successor's policy signatures.

Physical host sleep and roaming remain open.
Live two-chain application requests would extend the baseline. Go's
`daemon/circle.go` passes a single chain to `statement.Compile` in
`verifyHome`, `checkChain` and `Present`. The offline grant checks below
do not authorize data requests across circles.

## Fabric

- [x] TCP, QUIC, peer gating, ping, automatic circuit reservations,
  discovery and recovery to direct links. See `tests/transport.rs` and
  the Go relay and mesh tests in `tests/interop`.
- [x] Sustained fallback through a Rust relay. In `TestRustLighthouse`,
  two Go members transferred 1 MiB. With `FABRIC_LONG_RELAY=1` the
  receiver returned the matching SHA-256 digest on the same stream
  after 125 seconds. A stranger could neither reserve nor open a circuit.
- [x] Single-circle direct membership, signed record exchange, durable
  removals and restoration through `/fabric/auth/2` and `/fabric/sync/2`.
  See `TestMeshPersistence`.
- [x] IPv4 packet routing and authoritative UDP/TCP DNS based on the signed
  roster. See `src/overlay/tests.rs` for the stream, packet and DNS checks.
- [x] Linux TUN with Go and Rust peers. The isolated `tests/interop/overlay.sh`
  lab checks DNS, bidirectional pings and a checksummed TCP transfer.
- [x] Rust registers with systemd-resolved, routes a lookup and leaves
  no link-specific resolver after shutdown in `tests/interop/resolved.sh`.
  The private bus runs in a disposable container. `tests/interop/dns_policy.cjs`
  checks the policy preview. The Rust unit test writes into a temporary
  directory and verifies that other rules are preserved.
- [x] Real systemd, polkit and resolved in `tests/interop/systemd.sh`.
  The unit registers DNS, an outside command under the same UID is
  denied, and a restart without TUN removes the interface and DNS route.
- [x] Replace a disposable Go system service with Rust and restore Go
  while Go and Rust observers stay online. `tests/interop/systemd.sh swap`
  checks peer identity, fresh authentication and sync, both agent strings,
  routed DNS, TUN cleanup and unchanged Go configuration, key and certificate.
- [x] Native persistent relay, listed and dark startup, announced endpoints,
  operator and bootstrap pins. See `TestNativeGate`, `TestNativeQueue`
  and `TestNativeQueueCLI` in `tests/interop/gate_test.go`.
- [x] Gate DNS TXT lookup, matching the circle pin and deriving QUIC and
  TCP routes. See the isolated UDP test in `src/circle/bootstrap.rs`.
- [x] Persistent native listeners, pins, announcements, queue, listed
  mode, relay, TUN, DNS and Vault settings. `TestConfigGate` covers
  validation, Go config reads, live vs saved policy, a Go reservation,
  a dark restart and remote management through a saved pin.
- [x] Automatic hostname address refresh and end-to-end enrollment
  through a published name in an isolated DNS zone. `tests/interop/dns.sh
  rotate` checks TXT discovery, approval, restart with saved DNS pins
  and both TCP and QUIC announcements after a five-minute refresh.
- [x] Check new announcements against the device identity on save.
  `TestConfigAnnouncementIdentity` checks TCP and QUIC, mismatches,
  atomic rejection, explicit override and unreachable warnings.
- [x] Coordinated QUIC hole punching across two Linux NATs.
  `tests/interop/nat.sh` checks a circuit, authenticated direct links,
  ping on the DCUtR connection, sync and circuit retirement. See also
  `relay_coordinates_direct_quic_upgrade` in `tests/transport.rs`.
- [x] AutoNAT classifications and relay slot selection. The isolated
  `nat/probes.sh` phase tests allowed and blocked TCP dial-backs,
  then pauses a client across a gate restart and verifies a new slot.
- [x] `TestMeshRelayRenewal` checks two accelerated renewals at a Go
  relay, then a new circuit, ping and authentication past initial expiry.
- [x] Recovery after losing the network interface and moving between
  Linux NATs. `tests/interop/nat/roam.sh` checks both directions, a new
  signed admission per outage, listener replacement, identity, gate
  reservation, direct ping and sync without restarting the client.
- [ ] Long-running renewal, physical host suspend and real-world roaming.
- [x] Live local status and authenticated link reporting through a private
  control socket. See `TestNativeQueueCLI`. Fabric, Vault and Astral share
  the UID check in `src/local_socket.rs`. Its tests cover wrong UIDs,
  private directories, socket mode and preservation of unrelated files.
- [x] Per-circle and combined diagnostics. `TestStatusDiagnostics`
  checks unavailable and retired circles, dark inbound refusals, expiry,
  verbs and conflicting IPs. `tests/interop/resolved.sh` checks the DNS
  flag alongside a real resolver query.
- [x] Per-address AutoNAT v2 diagnostics. `TestAutoNATGate` checks an
  authenticated Go caller and the observed IP restriction. `TestAutoNATClient`
  uses the Go protobufs, a data challenge and a fresh callback. The
  `nat/probes.sh` lab distinguishes reachable and blocked ports on
  the same node. The v1 result still controls relay selection.
- [x] Single-circle graph and member-only `/fabric/links/1`. `TestGraph`
  checks Go wire interoperability, text and JSON, local measurements,
  invalid reports and withdrawal during cache reuse. The graph unit tests
  check deduplication and RTT selection.
- [x] Service path inspection, system and user units and a user install.
  `tests/interop/service.py` uses a temporary home, a stub manager,
  `systemd-analyze verify`, an installed daemon and real Vault paths.
- [x] Native service upgrade and executable rollback through the deploy
  CLI. `tests/interop/deploy.py` runs the remote script with local SSH
  and systemctl stubs and real daemon processes. It checks wrong paths,
  truncated uploads, failed restart, rollback and healthy replacement.
- [x] Real SSH upload, rollback and repeated checks in `tests/interop/ssh.sh`.
  A network-isolated container runs OpenSSH, a disposable user service
  and a systemctl stand-in. The test checks lock release, the exact
  executable bytes and the original PeerId.
- [x] [System service VM](docs/services.md#test-the-system-service-in-a-disposable-vm)
  checks actual systemd installation, two-circle mount permissions,
  UID, capabilities, loopback SSH upgrade, rollback to the original
  inode after a failed restart, stable identity and shutdown.
  It also checks a numeric peer sync without `/etc/resolv.conf`.
- [x] Bounded Go-input gate trial. `TestGateTrial` checks the authenticated
  queue, a real circuit ping and unchanged Go roster. The diskless
  `systemd.sh swap` guest verifies timed and failed startup restoration,
  the same PeerId, TUN, per-link DNS and non-root service accounts.
- [x] Import a stopped non-owner gate. `TestGateTrial` preserves a member
  learned from the network and rejects a mismatched PeerId, owner key,
  live socket and existing destination. `systemd.sh swap` checks identity,
  both application sockets, peer sync and DNS through native restart,
  verifies Go inputs and the trial snapshot by hash and restores Go.
- [x] [APT updates](docs/apt.md) in Ubuntu 24.04. `tests/interop/apt.sh`
  serves a signed suite over private HTTPS. APT rejected a mismatched
  fingerprint, altered InRelease and damaged package. Unattended upgrades
  skipped the package before opt-in and installed the candidate afterward.
  With `FABRIC_VM_KERNEL`, the systemd guest independently checks failed
  adoption recovery, a stable PeerId through migration and upgrade, the
  new version in status, a stopped service remaining stopped and retention
  of the workspace after removal.
- [x] Serve signed suites from nginx. `tests/interop/apt/site.sh`
  checks the HTTP challenge, HTTPS indexes for two suites, refreshing
  a suite and refusing different bytes at an existing package path.
  The lab uses a disposable signing key and a local TLS certificate.
- [x] Public `fabric-canary` installation on 2026-12-15. A fresh Ubuntu
  24.04 amd64 client accepted the signed index from `apt.ioa.rocks` with
  the archive fingerprint pinned. The downloaded package matched the local
  SHA-256, and the installed CLI reported `0.1.0-3 16a00138eacf`.
- [x] Import a Go gate without public announcements in the diskless
  `systemd.sh swap` guest. A transient read-only bind supplied the
  addresses for the trial and import. Rust ran from the package path,
  restarted and synced with Go and Rust peers. Go recovered on the
  original PeerId. The Go inputs and trial snapshot kept their hashes.
- [x] [Inventory a live Go node](docs/go-cli.md#inventory-a-running-go-node)
  before migration. Tested on a two-circle owner with a folder, a mount
  and hosted subjects, and a single-circle gate holding only metadata.
- [x] The [public installation guide](https://apt.ioa.rocks/dists/install.html)
  installed `0.1.0-3` on a clean Ubuntu 24.04 amd64 client. The update
  kept the current version and rerunning setup preserved the source.
  Browser checks copied both blocks at desktop and phone widths.
- [ ] Verify migration of an existing Go node with local Vault content,
  owner keys or hosted Astral journals before switching those machines.
- [ ] Observe the first scheduled gate package upgrade to a newer version
  and verify the running gate after its automatic restart.

## Circles

- [x] Device identity, named single-circle creation, age-protected owner
  seed, passphrase change and co-owner export and import. Go reads the
  key in `TestNativeOwner` and `TestNativeCircle`.
- [x] Device bundle enrollment, gate and device terms, subnet allocation
  and local duplicate prevention. See `src/circle/tests.rs` and
  `TestNativeCircle` for Go and Rust bundle checks.
- [x] Direct admission renewal, live removal and explicit restoration
  across restart. Go independently checks the results in
  `TestNativeCircle`. Ledger unit tests cover expiry without fallback.
- [x] First-circle queued enrollment, fingerprint comparison, approval
  and denial from a remote operator or on the owner. Go and Rust client
  tests cover the Rust gate in `TestNativeQueue`, `TestNativeQueueCLI`
  and `TestOwnerQueue`.
- [x] Device selection for renewal, removal and restoration.
  `TestDeviceTargets` checks Go fingerprints, PeerId prefixes, ambiguous
  names, protection against accidental self-removal and unchanged
  roster bytes on failed selection.
- [x] Expiring-device reports, live batch renewals, scope and IPv4
  changes. Go reads the renewed permissions in `TestRenewScope`.
- [x] Single-circle delegation, proof verification, reserved subnets and
  scoped revocation. See `TestDelegatedAdmission`, `TestGoDelegation` and
  the renewal and winner-order tests in `src/circle/tests.rs`.
- [x] Signed subject and bucket grants between held circles and local
  two-chain checks. `TestSharedGrant` and `TestSharedGrantGoInput` check
  Go interoperability, scopes, expiry, both key histories, retirement,
  independent withdrawal and revocation. `TestSharedGrantSync` checks
  propagation to a second device with neither owner key. See
  [the CLI example](docs/circles.md#check-a-grant-between-circles).
- [x] Offline foreign circle identity checks without a recipient roster.
  `TestForeignIdentity` compares direct and delegated Go signatures,
  expiry, domain and device checks with Go's statement verifier. A local
  grant cut still denies access. `TestSharedGrant` rejects stale copies
  for held and retired circles.
- [x] Rust standalone Astral callers can retain their own signing keys.
  [Public grants](docs/authority.md#bring-your-own-astral-signing-key)
  use the existing single-chain verifier. In `tests/boards.rs`,
  `standalone_publisher_keeps_its_key_and_uses_a_public_grant` checks
  publication, wrong key and issuer, scope, read denial and withdrawal.
  It also checks that offline `astral check-grant` rejects a different
  subject, verb or wildcard and leaves revocation checks to the gate.
- [x] Rust [board publisher delegation](docs/authority.md#delegate-publisher-management-for-one-board).
  `tests/boards/delegation.rs` exercises a standalone manager, publisher
  isolation, expiry bounds, durable withdrawal with Vault off, provider revocation and
  board recreation. One provider root signs the parent.
- [ ] Live two-chain Vault or Astral requests between circles. The Go
  CLI issues worker credentials. A shared resource grant between two
  circles currently supports local checks only.
- [x] Go-input mesh follows key handovers on disk and over the network.
  `TestMeshRotatedInput` recovers two transitions from the latest proof
  and authenticates to Go. `TestMeshKeyHistory` covers clean rotation,
  a removal invalidated by compromise, replay, forks and restart.
  `TestMeshRotatedDelegation` checks a successor-issued administrator,
  child admission, delegated removal and compromise of the successor.
  `TestMeshHistoryRefusal` learns a compromise from a rejected handshake.
  `TestMeshPersistence` verifies loss of local authority across restart.
- [x] Native owner rotation, export and co-owner refresh.
  `TestNativeRotation` checks a Go-readable handover, renewal, removal
  and restoration. `TestNativeOwnerRefresh` preserves an existing
  workspace and rejects rollback. `TestNativeQueueCLI` exercises approval
  under the new signer.
- [x] Compromise withdrawal and re-enrollment. `TestNativeCompromise`
  checks live withdrawal and a fresh admission. `TestNativeHandoverStop`
  and `TestNativeOfflineCompromise` check history-only refusals from
  Go and Rust and loss of access across restart.
- [x] Lapsed membership, removal memory and expiry-based cleanup.
  `TestNativeRetention` loads Go-signed admissions across two restarts,
  renews a lapsed device and explicitly restores one after expiry.
  Ledger tests check the deadline, unknown targets, legacy sweeps and
  permanent removals.
- [x] Multiple native circles under one device and process.
  `TestNativeMultipleCircles` checks distinct listeners, dark and listed
  policy, duplicate rejection, separate rosters, Vault and Astral, a Go
  peer, rotation, independent withdrawal and local retirement and resume.
  `tests/interop/service.py` checks per-circle sandbox paths.
- [x] Secondary gate enrollment and isolated worker authority.
  `TestSecondaryQueue` checks queue selection and verifies the device
  identity after approval. `TestCircleWorkerIsolation` uses the same
  subject and event ID under two owners and checks cross-circle denial.
  Each secondary circle has separate listener addresses, stores and SDK sockets.
- [x] Local per-circle TUN, DNS suffixes, network pins and PeerId limits.
  The systemd VM resolves `desk.fabric` and `backend.labnet` on separate links,
  rejects crossed names and removes both routes with `--no-tun`.
  `tests/interop/service.py` checks persistent interface allocation.
  Overlay unit tests cover conflicting routes, pinned prefixes and
  filtering DNS and packets in both directions.

## Vault

- [x] [Local participation](docs/participation.md) limits even wildcard
  admissions. `TestLocalParticipation` exercises two Rust peers, download,
  edit refusal, restart and a metadata-only downgrade over cached data.
  Store tests check same-name substitutions, new PeerIds, outbound
  snapshots, holder replies and identical bytes referenced by two buckets.
  The service test checks that withheld paths leave the sandbox plan.

- [x] Owner-signed genesis and policy, verified both ways with Go.
  `TestVaultCatalog` also checks foreign, stale and altered records.
- [x] Successor signatures and explicit catalog recovery on Rust peers.
  `TestVaultRotation` rejects a retired policy author. `TestVaultRotationSync`
  checks cached policies, stale reviews and refreshed signatures on a
  second peer. `TestVaultOwnerRecovery` covers blocked access, reclaim
  refusal and byte recovery across restart. Go Vault requires the
  original owner key.
- [x] Local object operations, streaming, ranges, conditional reads, tags,
  directory and symlink records, offline CLI and Unix API. See
  `TestVaultObjects` and the interrupted upload test in `src/vault/blob.rs`.
- [x] Persistent local placement, including read-only `none`, and live
  scope withdrawal. See `TestVaultObjects`.
- [x] Local trash, restore, versions and revert. See `TestVaultObjects`
  and the retention tests in `src/vault/store/history.rs`.
- [x] Manual scrub, quarantine, local replacement and reclaim. See
  `TestVaultMaintenance` for shared hashes, dry runs and corrupt downloads.
- [x] Single-circle metadata exchange with Go and Rust, signed policy
  updates, new buckets defaulting to `none`, and edits in both directions.
  See `TestVaultSync` and the catalog withdrawal in `TestVaultPeerReads`.
  The ledger fixture in `src/vault/store/sync/tests.rs` checks a reader
  scoped to one bucket and a writer attempting to change another.
- [x] Concurrent versions of the same object and resolution. See
  `TestVaultConcurrent` for disconnected edits and `src/vault/object/merge.rs`
  for tag, rename and edit/delete races.
- [x] Held bulk deletions, offline rejection and confirmation.
  `TestVaultHeld` exercises the sliding window across restart and refusal
  to approve on a metadata-only placement.
- [x] Render name collisions between distinct objects. The tree tests
  reserve existing conflict names and implicit parents, and reverse
  input order. Identical primary content at one path appears once.
  The catalog keeps both IDs and their tags.
- [x] Serve whole blobs and Bao ranges to authenticated peers. Go
  verifies the proofs and scope boundaries in `TestVaultPeerReads`.
  A damaged outboard with a valid size and header releases no bytes
  through the Go verifier. Removing the cache entry lets Rust rebuild it.
  See `src/vault/store/peer.rs` for the reference index upgrade test.
- [x] Answer live holder queries for retained bytes, with a commitment
  only on full placement. See `TestVaultPeerReads` for cache downgrade,
  retained versions, reclamation and loss of peer access.
- [x] Verified range downloads from Go and Rust, offline partial reads
  and restart. `TestVaultFetchGo` and `TestVaultResume` check exact bytes.
  `TestVaultRejectProof` covers forged sizes, corrupt proofs, truncation,
  resuming at the first missing group and disk damage before publication.
  `TestVaultFallback` checks whole-file verification on a v2-only link.
- [x] Automatic replication of live heads on full placements and repair
  after scrub. `TestVaultResume` covers a placement change, an empty
  file and restoring damaged content from a Rust peer.
- [x] Cache budgets, local read grace and live confirmation by a full
  holder. `TestVaultCacheGo` and `TestVaultCacheRust` verify eviction
  and fetching again. `TestVaultCacheRefusal` checks missing and malformed
  replies. `TestVaultCacheRecheck` changes another bucket's placement
  during a holder query. The sweep unit test checks seven-day cleanup,
  recent files, orphaned maps and open downloads.
- [x] Hourly reclaim and resumable monthly scrub of the default store.
  The tests in `src/vault/store/maintenance/` advance a simulated timer,
  reopen at a saved hash prefix and check when the next pass is due.
  `TestVaultMaintenance` checks the Go client's scrub status on restart.
- [x] Peer presence, placement and content counts over `/vault/hello/1`
  and `/vault/place/1`. `TestVaultDirectory` checks both directions with
  Go, `TestVaultDirectoryOffline` retains the last report on disconnect
  and `TestVaultPeerReads` withdraws sync scope on an existing link.
  Both implementations fetch from connected peers. See Go's
  `vault/daemon/sparse.go` and `vault/daemon/sync.go`.
- [x] Device-local storage roots. `TestVaultRootLocal` covers missing
  disks, rebinding, cross-root reads, offline access, scrub and reclaim.
  `TestVaultRootPeer` verifies remote downloads, serving, repair and
  eviction. `TestVaultRootDuringUpload` changes disks during a write.
  `TestVaultRootIsolation` checks workspace separation and symlink refusal.
- [x] One-shot directory projection through the Go client and offline
  Rust CLI. `TestVaultProject` checks conflict copies, empty directories,
  executable bits, modification times, symlinks and edit isolation.
  `TestVaultProjectRefusal` covers unsafe links, corruption and internal
  paths. Rust requires a new or empty destination.
- [x] Writable folder placement and startup reconciliation.
  `TestVaultFolderGo` transfers automatic edits and deletion with a Go peer.
  `TestVaultFolderLocal` exercises policy filters, a missing disk, CLI
  rescan, working file damage and detachment. Watch tests check nested
  events and the fallback interval. The materialization test changes a
  file between the walk and publication.
- [x] `TestVaultFolderHold` parks 24 deletions across restart, rejects
  and restores them, then confirms a second batch. `TestVaultFolderConcurrent`
  resolves disconnected edits through the filesystem.
  `TestVaultFolderTwoLocalWriters` covers CLI revisions during downtime.
  `TestVaultFolderSafety` checks existing data, overlap and link confinement.
- [x] Daemon-owned Linux FUSE mounts. `TestVaultMountRead` and
  `TestVaultMountWrite` use the Go control client and Rust CLI against
  kernel mounts across restart. They check read-only enforcement,
  duplicated descriptors, fsync, truncate, tree edits, rename over an
  existing document and refusal of `none` beneath a writer.
- [x] `TestVaultMountRecovery` covers external unmount, overlapping paths
  and an occupied mount point during restart. `TestVaultMountRefusal`
  checks reader consistency, recovery of unpublished bytes and live
  scope withdrawal. `TestVaultMountConflict` resolves disconnected edits.
- [x] `TestVaultMountGo` reads a range from a Go holder and returns a new
  file. `TestVaultMountTwoWriters` exercises two Rust mounts on one
  machine with executable bits, mtime, links and empty directories.

## Astral

- [x] Rust-only [replication experiment](crates/fabric-replica/README.md).
  `cargo test -p fabric-replica` covers process crashes and invalid histories.
  `cargo test -p fabric-rs --lib replication` exercises a passive board copy
  over loopback libp2p and independent Vault metadata feeds locally.
- [x] Opt-in [passive board mirror](docs/boards.md#mirror-one-board)
  over Rust libp2p. `tests/boards/mirror.rs` checks two-sided enrollment,
  multi-page bootstrap, offline catch-up, compaction, quota rollback,
  loss of Astral scope and the stored post, cursor and drain setting. `tests/boards/delegation.rs`
  verifies a live publisher withdrawal reaches the passive copy once.
- [x] [Planned transfer of one persistent board](docs/boards.md#move-a-board).
  `tests/boards/handoff.rs` rejects stale state, a missing withdrawal and
  premature promotion. It exercises restarts, receipt retries, a new
  circle revocation during transfer and publisher deduplication.
- [x] [Three-voter lab](crates/fabric-replica/README.md#three-voter-trial)
  with independent SQLite journals and a pinned loopback libp2p client.
  `ordered_board_survives_unplanned_writer_loss` exercises abrupt loss,
  a lost reply, duplicate suppression, withdrawal and isolation.
  Test-only transport and synthetic authority.
- [x] [Fault simulation and bounded agreement check](crates/fabric-replica/README.md#replay-a-fault-schedule)
  for the experimental voter. The Rust simulator checks recoverable decisions,
  retries, withdrawal and catch-up. The TLA+ model checks one slot.
  Synchronized proposers can all return retry.
- [x] [On-demand coordinator lab](crates/fabric-replica/README.md#elect-a-coordinator-on-demand).
  `elected_coordinator_serializes_cold_start_and_rotates_on_loss` runs
  three simultaneous appends, failover and rejoin on loopback. The
  elected voter still needs a majority for every current operation.
- [x] Rust-only [three-daemon board failover](docs/boards.md#replicate-a-board-on-three-listed-gates).
  `tests/boards/ordered.rs` kills the coordinator, checks a delegated
  publisher withdrawal, an idempotent retry and a saved cursor, isolates
  the last voter, then restarts the first and checks grant revocation.
  The separate Messenger trial exercises two MLS guests.
- [ ] Changing voter sets and replacing lost storage. Ordinary and mirrored
  boards still have local receipts and need a signed fence for a move.

- [x] [Local Astral snapshots](docs/boards.md#back-up-the-journal).
  `online_backup_recovers_the_board_and_its_cursor_without_sidecars`
  in `tests/boards.rs` restores a snapshot taken during service,
  verifies the journal, saved cursor and deduplication, and confirms
  the later append is absent.

- [x] Rust extension for [single-host boards](docs/boards.md).
  `cargo test --locked --test boards` starts Rust daemons and standalone
  readers on loopback. It covers independent late readers, crash replay,
  stale journal rejection, credential withdrawal, work queue isolation,
  offline publication across restarts, retries, byte-bounded pages and
  a Vault folder handoff. The file remains unchanged during this test.

- [x] Local subjects, append, read and durable cursors. The Python
  lab in `tests/interop/astral.py` restarts after SIGKILL and verifies
  the cursor, pending work and replies.
- [x] Local shared and exclusive claims, expiry, retries and acknowledgment.
  See `TestAstralCalls` and `TestAstralDelivery` for lease takeover,
  competing consumers, capacity, idle expiry and register operations.
- [x] Local signed request/reply, principal checks, quotas and atomic
  completion. `TestAstralCalls`, `TestAstralQuota` and the Python lab
  cover signatures, revocation, quota rollback and a failed ack.
- [x] Heartbeats, monitors, watcher notifications and register routing.
  `TestAstralMonitors` sends signed updates from Go to Rust and checks
  two generations of lapse notices routed back to a Go queue.
- [x] Authenticated registry exchange and signed v2 operations over
  libp2p. `TestAstralMesh` exercises Rust and Go as both host and client.
  `TestAstralWithdrawPlacement` narrows a live host's admission.
- [x] Durable device outbox, retry after both processes restart, signed
  and awaited send refusals. See `TestAstralOutbox`.
- [x] Spread selection, drain, offline failover, cross-host claims and
  reply routing. `TestAstralSpread` checks three Rust devices, matches
  Go's rendezvous ranking and rejects duplicate ordinary hosts.
- [x] Recover a lost remote claim reply. `TestAstralClaimReset` drops the
  first response after the Go journal leases the event. Rust retries
  once on the same host and acknowledges the recovered job.
- [x] Collect an outstanding reply after a reset. `TestAstralOutcomeReset`
  drops the first response from Go. Rust reads the same signed reply
  on a second stream before releasing it.
- [x] Manual host selection and mixed Go/Rust spread queues.
  `TestAstralMixedSpread` pins each host, clears the selection and
  claims and acknowledges both jobs from a Rust client.
- [x] Direct and device-issued worker credentials, local checks and
  by-ID revocation. Go loads the keys and verifies the signed claim and
  revocation in `TestWorkerGrants`. `TestRenewScope` checks narrowing.
- [x] Read event content from stdin for local and standalone workers.
  `tests/interop/astral.py` checks signed multiline calls and replies.
  `TestAstralRustWorker` checks piped messages with Go and Rust hosts.
- [x] Local worker operations from the Rust CLI, Go daemon client and
  Python SDK on a running Rust journal. See [the lab](docs/astral.md).
- [x] Two-node Python SDK delivery and recovery of a missing registry
  snapshot without disconnecting. See `tests/interop/astral.py`.
- [x] Worker grants across clean handovers and compromise.
  `TestRotationWorker` checks reversals of compromised revocations.
  `TestAstralWorkerRotation` checks live Go workers against a Rust gate.
- [x] Standalone workers and cached proofs. `TestAstralRustWorker`
  exercises the CLI against Go and Rust listed gates over TCP and
  against Rust over QUIC.
  `TestAstralRustWorkerDark` checks the dark default.
  `TestAstralGoWorker` verifies signed completion across connections,
  retention past the grace period and live revocation.
  `TestAstralVisitor` checks explicit presentation, registry refusal,
  modified requests and cache removal on reconnect with the same peer ID.

## Regression run on 2026-12-14

At Rust `324e110` against Go `e1570bf`, formatting, Clippy with warnings
as errors and all 74 Rust tests passed. All 97 Go interoperability
tests passed without skips in three groups (39 Vault, 16 Astral, 42
other). FUSE was required. The final run also passed the Python SDK,
installer, deployment, OpenSSH, policy, NAT, DNS, resolved and both
TUN labs. Separate runs verified the 125-second relay and the VM swap.
The [verification commands](README.md#verification-and-limits) describe
how to repeat the checks.

After the socket and admission changes through `3aea7d0`, formatting,
Clippy, all 77 Rust tests and all 97 Go interoperability tests passed
again with FUSE required. The Python SDK and service tests also passed.
A disposable client running under a second UID reached each socket and
was disconnected before sending a request. The owner still had access.

For the 2026-12-15 participation changes, 83 Rust tests and Clippy passed.
All 99 top-level Go interoperability cases passed during development.
The final build repeated the gate configuration, multi-circle, local
participation, root isolation and Rust/Go Vault sync cases. The service
planner and both diskless systemd VM scenarios passed. No live node
participated in these checks.

## Baseline evidence

Use the Go checkout's `docs/getting-started.md`, `docs/operations.md`,
`vault/README.md` and `docs/messaging.md` for workflows. Check its CLI help
and implementation for the remaining flags, wire formats and edge cases.
Use fresh keys and temporary state for destructive tests.
