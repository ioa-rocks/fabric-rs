# fabric-rs

Experimental Rust implementation of Fabric using rust-libp2p. The
[backend checklist](PARITY.md) tracks features against the Go node.
See [From the Go CLI to Rust](docs/go-cli.md) for command equivalents
and ways to try Rust alongside an existing installation.

Start with the [Linux installation guide](#install-on-linux).
Then [create a native circle](docs/circles.md),
admit a second device and run both with `up`. The walkthrough uses
loopback addresses and no privileged networking. One device can
[participate in several circles](docs/circles.md#use-several-circles).
To host introductions,
process join requests and relay traffic, [run a gate](docs/gates.md).
For automatic startup, [install the native systemd service](docs/services.md).
On Debian and Ubuntu, [use signed APT packages](docs/apt.md) for optional unattended upgrades.
For an existing single-circle Go gate, [trial and import its identity](docs/services.md#trial-a-single-circle-gate-with-an-existing-go-identity).
See [authority](docs/authority.md) for delegation, renewal and worker keys.
[Read an Astral board](docs/boards.md) with independent, durable cursors from the Rust client or CLI.
[Run an Astral queue across devices](docs/astral.md) with the CLI or Python SDK.
[Run a worker without a daemon](docs/astral.md#run-a-standalone-worker)
using a scoped key and a listed gate.
[Use Vault](docs/vault.md) to store files, inspect versions, recover
content and [replicate files between devices](docs/vault.md#exchange-metadata).
A running node can [sync a working directory](docs/vault.md#sync-a-working-directory),
[mount a bucket on Linux](docs/vault.md#mount-a-bucket-on-linux)
and exchange verified ranges with Go and Rust peers.

[Mirror a persistent Astral board](docs/boards.md#mirror-one-board)
to a second trusted Rust member. Both devices opt in. The copy stays
passive and confirmation is asynchronous.
[Try the replication lab](crates/fabric-replica/README.md) to follow
two local journals through a lost acknowledgment and test independent
Astral and Vault adapters.

## Install on Linux

The same `fabric-rs` executable runs the node and the CLI. Choose one
installation method.

- **Source** gives you the current checkout, including Astral boards and
  per-circle participation settings. Use the installer below or
  [install the binary manually](#manual-binary-install).
- **[Signed APT package](#install-with-apt)** skips compilation on
  supported Ubuntu amd64 machines. The `0.1.0-3` canary predates those
  features.
- If you **already run a service**, follow the [service guide](docs/services.md)
  for your installation.
  A user copy can take precedence over a system binary on your PATH.

### Build from source

Use a current [stable Rust toolchain](https://www.rust-lang.org/tools/install)
with Cargo. The source build was tested with Rust 1.93.1. On Ubuntu,
install the native build tools first.

```sh
sudo apt update
sudo apt install git build-essential pkg-config cmake perl
```

### Install for your user

Run the installer as your normal user, without sudo.

```sh
git clone https://github.com/ioa-rocks/fabric-rs.git
cd fabric-rs
./install.sh
"$HOME/.local/bin/fabric-rs" --version
```

The installer builds a release using the pinned dependencies in
`Cargo.lock` and installs it at
`~/.local/bin/fabric-rs`. It leaves services, keys, workspaces, networking
and Go Fabric unchanged. To use the short command in this shell, run
`export PATH="$HOME/.local/bin:$PATH"` and check `command -v fabric-rs`.

**Update** from the same checkout with `git pull --ff-only && ./install.sh`.
Back up your workspace before upgrading. Restart any foreground node
yourself to pick up the new binary.

**Uninstall** by stopping the foreground process and running
`./install.sh --uninstall`. Only the executable and its checksum receipt
are removed. The installer refuses an unrelated binary, a changed file
or an existing Fabric user unit in the standard systemd user directory.

### Manual binary install

For a manual install, clone the repository as above and skip `./install.sh`.
Run these commands from the repository root with a free destination.
The `install` command replaces an existing file.

```sh
cargo build --release --locked --bin fabric-rs
install -Dm755 target/release/fabric-rs "$HOME/.local/bin/fabric-rs"
"$HOME/.local/bin/fabric-rs" --version
```

To uninstall a manual copy, stop the node and remove that executable.
Keep the workspace if you plan to reuse its identity.

### First run

Try a new circle on loopback without changing the host's routes or DNS.
Choose a temporary owner passphrase when prompted. The printed directory
contains the test keys. The examples use the per-user binary. For APT,
substitute `/usr/bin/fabric-rs` in both terminals.

```sh
bin="$HOME/.local/bin/fabric-rs"
workspace=$(mktemp -d)
echo "$workspace"
"$bin" circle init --state "$workspace" --name lab --device desk \
    --listen /ip4/127.0.0.1/tcp/0
"$bin" up --state "$workspace" --no-tun
```

In another terminal, substitute the printed directory and use the same
binary to check the node.

```sh
"$HOME/.local/bin/fabric-rs" status --state /path/to/printed/directory
```

Press **Ctrl+C** in the first terminal to stop it. Remove the temporary
directory when finished. For a real device, use a persistent private
workspace outside any Go state. Follow the [circle walkthrough](docs/circles.md)
to enroll devices or [join through a gate](docs/gates.md#admit-an-applicant).
For automatic startup, see [systemd setup](docs/services.md). The user
service disables TUN. The system service can run the overlay and DNS.

## Install with APT

Use the [public canary](https://apt.ioa.rocks/dists/install.html) for
testing on Ubuntu 24.04 or 26.04 (amd64). Paste this block into Bash
on a new machine with `wget` and `sudo`. It verifies the public key and
two APT configuration files before installing them. Check the archive
fingerprint against a trusted copy before adding the repository.

<!-- apt-install -->
```bash
(
  set -e
  if [ -e /etc/apt/sources.list.d/fabric.sources ]; then
    echo "Fabric is already configured. Check apt-cache policy fabric-rs."
    exit 1
  fi
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  cd "$tmp"
  wget -nv https://apt.ioa.rocks/{fabric.gpg,dists/fabric.sources,dists/fabric.pref}
  sha256sum -c <<'SUMS'
50ab3961e4f53327e8601ca71255630603f7f704608f662841f46bba3a3279e4  fabric.gpg
f2b0ace283027b1ff33f323abc5bc79b485f8777431d45135167248c457e492d  fabric.sources
31f793245ce2323420f6688711b66e834ca47a83fc5f4be7c7fb7b2cc59012a6  fabric.pref
SUMS
  sudo install -Dm644 fabric.gpg /etc/apt/keyrings/fabric.gpg
  sudo install -m644 fabric.pref /etc/apt/preferences.d/
  sudo install -m644 fabric.sources /etc/apt/sources.list.d/
  sudo apt update
  sudo apt install fabric-rs
  /usr/bin/fabric-rs --version
)
```
<!-- /apt-install -->

The archive fingerprint is `D9BA8474D45AAB4228C00065EA50F1956C10C51A`.
APT stores the public key once per machine. For later updates run
`sudo apt update && sudo apt install --only-upgrade fabric-rs`.
Installation leaves existing nodes alone. To start a new node, follow
the [circle walkthrough](docs/circles.md) with `bin=/usr/bin/fabric-rs`.
See the [APT guide](docs/apt.md) for service migration and automatic updates.

## Desktop client

[Install Fabric Desktop](https://github.com/ioa-rocks/fabric-gtk#install-on-linux)
for an optional GTK 4 window and panel indicator. On Ubuntu amd64 with
the public canary configured above, allow the extra package on this
desktop. The original APT preferences allow only the node.

<!-- apt-desktop -->
```bash
sudo tee /etc/apt/preferences.d/fabric-gtk.pref >/dev/null <<'PREF'
Package: fabric-gtk
Pin: origin "apt.ioa.rocks"
Pin-Priority: 500
PREF
sudo apt update
sudo apt install fabric-gtk
/usr/bin/fabric-gtk --version
```
<!-- /apt-desktop -->

Open **Fabric Desktop** from Applications or run
`/usr/bin/fabric-gtk --state "$workspace"` as the user running the node.
The GUI uses a separate package and never enables a service. Keep gate
hosts on their existing channels.

The [local client crate](crates/fabric-client/src/lib.rs) queries Fabric,
Vault and Astral over the existing Unix sockets. It shares the framed
Fabric control protocol with the CLI and has no GTK or libp2p dependency.

The node status now includes the local circle name, the number of pending
admissions and the IDs of buckets with in-flight Vault downloads. A read
or a replication task can initiate a download. Finishing the last fetch
or cancelling it clears the bucket from the list. File coverage and
network activity are separate measurements.

## Relay example

Three disposable nodes can reserve a relay slot, ping through the circuit, then tear it down
by revoking the destination. Run the demo on Linux with Rust and Cargo
(tested with Rust 1.93.1).

```sh
cargo run --locked --example relay
```

The demo uses loopback, ephemeral Ed25519 keys and a 15-second deadline.
It exits after checking that the ping used the relayed connection and
revocation closed it. No daemon, root access or external peers are needed.

## Probe peers with an existing Fabric identity

The separate `probe` command checks whether a Rust process can stand in
for a Go device long enough to authenticate and ping its peers. First
validate the local files offline. This command does not open network
connections and can run while Go is active.

```sh
cargo run --locked -- probe --state "$HOME/.config/fabric" --check
```

For a timed network test, stop the Go daemon first and arrange to restart
it afterward. Stopping it interrupts any overlay, DNS, Vault mounts and
messaging it provides. The probe refuses a present Go control socket.
Never run both implementations with the same identity simultaneously.

```sh
./target/debug/fabric-rs probe --state "$HOME/.config/fabric" --seconds 12
```

The probe reads the device key, certificate, configuration, matching circle
roster and signed peer address cache. It leaves those files untouched and
does not need the circle signing key. It uses the configured listeners and
direct addresses from bootstrap pins and verified peer records. It counts
a peer once after both a successful outbound `/fabric/auth/2` exchange and
a ping on the same connection. Its exit status reports whether any peer
verified. Compare the names with the Go baseline to assess coverage.

[Admission verification](src/auth.rs) is deliberately narrow. It checks
the Ed25519 signature over the original CBOR payload, the configured circle,
the member role, time window and authenticated device identity. It accepts
direct root admissions from statement versions 1 and 2 in one circle.
Unsupported history, including removals, proofs and handovers, stops the
trial. This command never grants access to application protocols, publishes
roster changes or serves relay traffic.

## Run a persistent mesh

Use a disposable Go identity in a test circle. Stop its Go daemon first.
The mesh advertises listening addresses and exchanges signed membership
and address records with peers. It runs until Ctrl-C unless given
`--seconds` for a timed trial.

```sh
cargo run --locked -- mesh --state /path/to/go-state --store /path/to/rust-store
```

Keep the Rust store outside the Go state directory. Each launch merges
the read-only Go input into the [Rust snapshot](src/mesh/store.rs) for
the same device and circle. Rust locks the device key and store against
other Rust writers. It atomically replaces `mesh.cbor` (0600) before using
changes. Keep this file across restarts. Deleting or rolling it back can
lose removals. Go will not see changes from this file if you switch back.

The [mesh](src/mesh/mod.rs) starts with bootstrap addresses and signed
peer records. After `/fabric/auth/2` it exchanges the full circle over
`/fabric/sync/2` on connection, after changes and every minute. It dials
current members over TCP, QUIC or an authenticated relay. Signed peer addresses expire
after 48 hours without refresh. The cache remembers the highest sequence
even after expiry. Local records use nanoseconds for ordering with Go.

The [ledger](src/mesh/ledger.rs) supports one Ed25519 circle, direct and
delegated v1/v2 admissions, individual revocations, legacy sweeps and v2
device removals. Restoring a device requires an admission acknowledging
all known removals. Expiry or revocation of the winning admission cuts
access, including existing connections.

Native `up` and Go-input `mesh` follow [signed key handovers](src/authority/history.rs)
from disk, handshakes and sync. It verifies up to 16 transitions from
the original circle DID. Clean rotation preserves facts issued through
the handover second. A compromise invalidates everything issued by that
key, including removals. The Rust snapshot retains the verified history
even if the local device loses access. Keep that snapshot across restarts.
Successor signatures require the corresponding handover in the received
or saved history and the exact signed proof inside the statement.

See [rotate the owner key](docs/circles.md#rotate-the-owner-key) and
[recover Vault signatures](docs/vault.md#recover-vault-signatures)
before rotating. Go Vault cannot verify successor signatures.
Rust [retains lapsed admissions](docs/circles.md#renew-a-lapsed-device)
for 400 days. Each roster must fit the protocol limits (64 KiB hello
and 1 MiB sync). Native `up` supports a listed queue and relay. The
Go-input `mesh` command keeps its single-circle client defaults.

### Inspect a running native node

Use the same workspace as `up`. A separate terminal can query the
daemon over its private control socket.

```sh
./target/debug/fabric-rs status --state "$owner"
./target/debug/fabric-rs status --state "$owner" --all
./target/debug/fabric-rs graph --state "$owner"
./target/debug/fabric-rs graph --state "$owner" --json
```

`status` shows each authenticated connection and the latest successful
ping. A link with `dcutr: true` is the exact connection reported by the
hole-punching protocol. `nat` and `nat_confidence` report the local
AutoNAT v1 estimate. A private lab address can leave it at `unknown`.

`reachable_addrs`, `unreachable_addrs` and `unverified_addrs` describe
individual TCP and QUIC candidates observed through a pinned, authenticated
AutoNAT v2 gate. Each public result needs a fresh connection on the
matching transport and port with the expected nonce. A dial failure
marks only that address. Refusals, timeouts and inconsistent replies
leave the candidate unverified. Without a compatible pin the lists
are empty. A result lasts up to five minutes on the same connection.
These diagnostics do not change routing or relay selection.

A Rust relay handles dial requests only from authenticated members.
It pins the callback to the requester's PeerId and directly observed
IP. It limits concurrent requests to four and waits four seconds
between requests from one member.

Use `--in-circle LABEL` to inspect a secondary circle. With `--all`,
each local label reports `running`, `unavailable` or `retired`. A stopped
node appears as unavailable. The report shows the listeners, inbound
policy refusal count since startup, relay reservations, member verbs,
duplicate IPs and admissions with less than 30 days left. The `lapsed`
list shows retained expired admissions. A link's `agent` string is
self-reported. The `overlay` and `dns` flags indicate running tasks.
Check resolver registration separately with `resolvectl status`.

`graph` shows one link per pair, preferring direct local connections.
The JSON fields are `self`, `peers` and `links`. A peer's `connected` flag
describes its connection to this node. A reported link between two
other members can be visible even when only one connects here.

The [graph collector](src/mesh/graph/mod.rs) asks connected members for
their own observations over `/fabric/links/1`. Results can be partial.
The collector allows three seconds for a round, with up to 16 simultaneous
pulls and 2,048 remote observations. It caches remote observations for ten
seconds and rechecks membership and connections on every read. Remote
reports cannot override a local measurement or change a route.

### Local participation

A device can decline a bucket even when a circle owner grants full
rights. See [the project circle example](docs/participation.md) for deny by default,
pull-only access, PeerId lists, and using `backend.labnet` alongside
`nas.fabric`. Set these rules before first startup. Existing workspaces
keep their current access until you change it and restart.

### IPv4 overlay and DNS

On Linux the mesh can create `fabric0` when its signed admission includes
the `tun` verb and an IPv4 prefix. This installs a host-wide route. Use
`--no-tun` to opt out, or `--no-dns` to keep only the bridge. The Go
configuration values `"tun": "off"` and `"dns": "off"` are honored.
Without the necessary device or permissions the mesh continues without
the affected feature. TUN setup requires access to `/dev/net/tun` and
`CAP_NET_ADMIN`. Binding port 53 may require `CAP_NET_BIND_SERVICE`.

The [bridge](src/overlay/bridge.rs) carries IPv4 packets on
`/fabric/tun/1` with MTU 1400 and bounded per-peer queues. Both ends
must have a valid assignment. It rejects spoofed sources and traffic for
a third device. A local address change or scope withdrawal stops the
interface until restart. The [resolver](src/overlay/dns.rs) serves A
records for single-label names like `laptop.fabric` on the local overlay
IP, over UDP and TCP. It tries to register the route-only `~fabric`
domain with systemd-resolved without prompting. If unavailable, query
the local overlay IP directly. Native secondary circles can opt into a
separate numbered interface and DNS suffix with a pinned subnet.
When subnets overlap, Fabric [maps the secondary locally](docs/participation.md#when-two-circles-use-the-same-addresses)
and preserves host numbers. `status --all` reports the interface, DNS
suffix, signed `ip` and device-specific `local_ip` per circle.

If the system resolver configuration cannot be read at startup, the
transport logs a warning and continues with numeric addresses. Restart
after restoring the resolver configuration to dial hostname pins.

### Relay recovery

The [mesh routing code](src/mesh/routes.rs) reserves up to two slots
when reachability is unknown or private. Candidates must authenticate
over a direct connection and advertise circuit-v2 HOP. Bootstrap peers
get priority and are the only NAT oracles. Rust includes confirmed
reservations in its signed address record and withdraws lost routes.

Direct dials get a two-second head start. The destination's signed
record can name a relay. Rust obtains the hop address from its own
authenticated connection or configured pin. It retries direct contact
on fresh signed addresses and periodically while relayed. It keeps the
circuit until a direct connection authenticates successfully.

To exercise a circuit even with a working LAN, add
`--relay-first PEER_ID --seconds 16` to the mesh command. This defers
both inbound and outbound direct connections to that one known member
for six seconds. Choose a peer advertising a circuit through a reachable
member relay. Look for `Authenticated` and `Sync` via relay, then direct.
The timer bounds the trial. Exit status alone does not prove connectivity.

## Run separate processes

For a private test, create two fresh device keys. Keep the same shell
variables for these commands. The key files are plaintext libp2p protobuf
with mode 0600. `init` refuses to overwrite an existing file.

```sh
cargo build --locked
bin=./target/debug/fabric-rs
dir=$(mktemp -d)
gate=$("$bin" init "$dir/gate.key")
leaf=$("$bin" init "$dir/leaf.key")
addr=/ip4/127.0.0.1/tcp/41001
"$bin" run "$dir/gate.key" --listen "$addr" --announce "$addr" \
    --relay --member "$leaf" --slots 0 &
pid=$!
"$bin" run "$dir/leaf.key" --member "$gate" --lighthouse "$addr/p2p/$gate"
# After the leaf prints its /p2p-circuit address, press Ctrl-C, then run
kill "$pid"
```

Use `run --help` for the remaining flags. Listeners default to loopback TCP
and QUIC on ephemeral ports. A relay needs a concrete announced address.
Use disposable identities and isolated networks. The `run` command uses a local
list of trusted PeerIds. Anyone who controls that list controls membership.

## How the components fit

- [Node](src/lib.rs) drives a Tokio swarm with TCP/Noise/Yamux, QUIC,
  Identify, ping, AutoNAT v1, circuit relay v2 and DCUtR. Library callers
  continuously poll `next_event()`. `revoke()` takes effect in memory and
  disconnects the peer. Supply `--revoked` at startup to retain a denial.
- [Gate](src/gate.rs) checks authenticated identities before opening
  application streams. Dark nodes reject strangers. Listed nodes and
  deliberate outbound dials allow a 30-second window. A direct connection
  to a pinned member also allows temporary dial-backs from its IP. This
  exception covers other peers sharing that IP. Revocation wins in both
  directions. Static transports give only members a relay HOP handler.
  A listed native gate permits negotiation and checks membership and
  Fabric authentication before processing HOP requests. Queued relay
  actions check the source and the actual destination connection again.
- [AutoRelay](src/autorelay.rs) prefers pinned member lighthouses, then
  connected members advertising HOP at their direct IP. Only pins act as
  NAT oracles. The first pin per PeerId wins. With private or unknown
  reachability, pending and active slots together default to two. A pending
  slot times out after 30 seconds. Failed relays wait 15 seconds before
  retry while another candidate can take the slot. The client handles
  renewal. Public reachability releases the listeners.

## Verification and limits

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --workspace --all-targets
# Release installer and a disposable loopback workspace
./tests/install.sh
# Optional, with Go and a sibling ../fabric checkout
tests/interop/run.sh
# Temporary user install and unit previews with systemd-analyze and FUSE
python3 tests/interop/service.py
# Diskless Linux VM with a real service manager, polkit, resolved and SSH
FABRIC_VM_KERNEL=/path/to/vmlinuz tests/interop/systemd.sh
# Replace a disposable Go service with Rust and restore Go under two live peers
FABRIC_VM_KERNEL=/path/to/vmlinuz tests/interop/systemd.sh swap
# Local deployment and rollback with SSH and systemctl stubs
python3 tests/interop/deploy.py
# An isolated OpenSSH server and a user-service stand-in in Alpine
tests/interop/ssh.sh
# DNS publication and enrollment inside one isolated Docker container
tests/interop/dns.sh
# Also wait for a real five-minute address refresh
tests/interop/dns.sh rotate
# Docker, a local alpine:latest, Linux nftables, nft and jq
tests/interop/nat.sh
# Linux kernel tests with Docker, /dev/net/tun and a local alpine:latest
tests/interop/overlay.sh
tests/interop/overlay.sh rust
# Host binaries for systemd-resolved, resolvectl and dbus-daemon, private bus
tests/interop/resolved.sh
# Evaluate the resolver policy preview with Node.js
node tests/interop/dns_policy.cjs
```

The overlay lab mounts the sibling source repositories read-only, generates
two disposable identities and gives the containers an internal Docker
network. It checks DNS, ICMP in both directions and a 1 MiB TCP transfer
against its SHA-256 digest. Only the containers create interfaces. It does
not exercise the host systemd resolver.

The [mount tests](tests/interop/vault_mount_test.go) use temporary
directories and the real Linux FUSE driver. They skip if `/dev/fuse`
is absent. Set `FABRIC_REQUIRE_FUSE=1` to make absence a failure.
The tests check daemon restart, external unmount, read-only and writable
access, dropped permissions and a range read from a Go node.

The optional tests use the Go node's dependency versions in read-only module
mode. They run a disposable Go Fabric AuthService against the Rust probe,
including negative checks for identity mismatches, expiry, tampering, live
state and revocation history. [The mesh test](tests/interop/mesh_test.go)
uses two Go peers and a Rust process. It checks signed discovery, recovery
after a forced exit with the bootstrap listener offline, removal, replay,
restoration, root handover and corrupt state. It also checks signed relay
publication, survival of a failed direct probe, upgrade, hop revocation
and an early inbound direct connection in a timed trial.
[The native circle tests](tests/interop/circle_test.go) use Go to
verify Rust signatures, owner encryption and restoration. [The gate
tests](tests/interop/gate_test.go) run Go and Rust clients against a
listed node, including a queue poll after reconnect, denied applicants,
operator pin enforcement and authenticated reservations.
The standalone relay tests check both
directions on loopback, including a Go relay with unlimited circuits and
a test-only loopback address filter. They also check that a stranger on
a listed Rust relay cannot reserve or open a circuit.
The Rust relay uses the largest circuit duration and byte count that
libp2p can advertise. It retains rate and concurrency limits. Two Go
peers check a 1 MiB transfer by SHA-256 over a Rust circuit. Set
`FABRIC_LONG_RELAY=1` when running the Go suite to delay the checksum
by 125 seconds on that same stream.

When upgrading rust-libp2p, review the locked `libp2p-stream` dependency
(currently `0.5.0-alpha`) alongside the swarm and protocol crates.
Three behaviors deserve separate checks.

- [Mesh authentication](src/mesh/mod.rs) sends one request per established
  connection. Recheck round-robin dispatch in `request_response` with
  simultaneous direct and relayed connections (`TestMeshRelayRecovery`).
- [Gate](src/gate.rs) checks the destination connection of relay handler
  notifications. Run the queued-revocation unit test and `TestRustLighthouse`.
- Exercise stream opening and closure with `tests/interop/overlay.sh`,
  `TestVaultPeerReads` and `TestAstralRustWorker`.

A live trial reached a Go peer over a circuit and then directly.
[The NAT lab](tests/interop/nat.sh) uses two Linux routers on internal
networks to test coordinated QUIC hole punching. A separate container
has only loopback and a global-scope address assigned inside it. A
pinned gate can dial back one client while a filter blocks the other.
The private client must keep its slot and recover it after a process
pause across a gate restart. `TestMeshRelayRenewal` uses six-second Go
leases to check renewal and a fresh circuit after the first lease ends.
The [roaming phase](tests/interop/nat/roam.sh) removes one client's
network interface, signs a new admission during the outage, then
connects the client through the other router and repeats the trip in
reverse. Each leg checks for the same PeerId, a replacement listener,
the signed admission, gate ping, sync and a relay slot. Physical host
suspend and roaming between real access networks remain unverified.

The [Astral worker tests](tests/interop/astral_worker_test.go)
exercise Go and Rust gates, scoped requests and grant withdrawal on
loopback. [The Vault tests](tests/interop/vault_test.go) use Go to
verify bucket signatures and operate a local Rust store over its Unix
socket. [Peer read tests](tests/interop/vault_peer_test.go) verify
Rust range proofs in Go. [The sync tests](tests/interop/vault_sync_test.go)
exercise mixed Go/Rust metadata exchange, disconnected edits and held
deletions. [Download tests](tests/interop/vault_download_test.go) check
Go proofs in Rust, restart after a partial read, whole-file fallback and
automatic repair after scrub. [Folder tests](tests/interop/vault_folder_test.go)
cover automatic edits, restart, rejected deletions and a detached volume.

Licensed under [MPL-2.0](LICENSE).
