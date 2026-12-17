# Run the native workspace as a service

Initialize or join a [native workspace](circles.md) first. Start it in
the foreground and verify `status` and `graph` before installing a unit.
Save the intended startup policy with [config](gates.md#save-settings-across-restarts).
Stop the foreground process before starting a service. Use only one
service manager per workspace.

Run the CLI and SDK clients under the account that owns the store.
Fabric, Vault and Astral each bind a separate `control.sock` inside a
private directory. Each socket uses mode `0600` and checks the client's
Unix UID before reading a request. A process running as a different
user cannot use the API simply by gaining access to the socket path.

Build and inspect the proposed user unit from the repository root.

```sh
cargo build --release --locked
bin=$PWD/target/release/fabric-rs
"$bin" up --state "$workspace" --paths
scripts/install-systemd.sh -s "$workspace" -b "$bin" --print
```

`--paths` lists the node input directory, writable store, placement
roots, folders and mounts without starting a daemon. The installer
uses this output when building a sandbox. It includes each enabled
secondary circle. Installation creates missing stores with mode 0700
as the service account before systemd sets up the mount namespace.
Rerun the system installer after adding, retiring or resuming a circle
so the sandbox sees the correct paths. `--print` does not copy
files or call the service manager. Omit `--print` to install, enable
and restart `fabric-rs.service`. The Go executable, service and state
have separate names. Check for conflicting listeners, mounts and
overlay routes before startup.

## User service

The [standalone installer](../README.md#install-for-your-user) and the
user unit use the same binary path. If you used `./install.sh`, stop the
foreground node and run `./install.sh --uninstall` before installing the
user unit. Keep the release build in `target/release` for the commands
below. Once the unit is installed, use the service installer for updates.

The default installer writes `~/.local/bin/fabric-rs` and a unit under
`$XDG_CONFIG_HOME/systemd/user` (normally `~/.config/systemd/user`).
It always passes `--no-tun`. This leaves networking on the shared host
alone. The daemon runs with your account's normal file permissions.
It can serve Vault mounts if the FUSE helper is available.

```sh
scripts/install-systemd.sh -s "$workspace" -b "$bin"
systemctl --user status fabric-rs.service
"$HOME/.local/bin/fabric-rs" status --state "$workspace"
journalctl --user -u fabric-rs.service -f
```

To stop and disable the user service, run
`systemctl --user disable --now fabric-rs.service`.

## System service on a dedicated machine

Preview the sandbox as the service user. The system installation uses
`/usr/local/bin/fabric-rs` and `/etc/systemd/system/fabric-rs.service`.
The daemon runs under the named non-root account. Use a trusted build.

```sh
scripts/install-systemd.sh --system -u "$(id -un)" -s "$workspace" -b "$bin" --print
sudo scripts/install-systemd.sh --system -u "$(id -un)" -s "$workspace" -b "$bin"
systemctl status fabric-rs.service
/usr/local/bin/fabric-rs status --state "$workspace"
```

Systemd grants the daemon the network administration and low-port
binding capabilities needed for TUN and DNS. Use `--no-tun` to omit
both capabilities and disable the overlay. The sandbox hides home
directories, makes the system read-only, exposes the node input
read-only and allows writes to the store and declared storage
locations. Use `-w /absolute/path` for an additional directory before
configuring a new placement and rerun the installer after changing
storage paths.

The system installer refuses declared FUSE mounts by default. A mount
in the sandbox would be invisible to other applications. The explicit
`--allow-mounts` option removes the system sandbox and capability
bound for the mount helper. Review that tradeoff before using it.

To stop and disable the system service, run
`sudo systemctl disable --now fabric-rs.service`. Disabling either
service leaves the binary, unit and workspace in place.

## Upgrade with APT

See [APT updates](apt.md) to adopt a running system service or install
a new one with `--system --package`. APT owns `/usr/bin/fabric-rs`.
Use the SSH workflow below only for manually installed binaries.

## Upgrade an installed native service over SSH

Run the desired build of `fabric-rs` on a machine compatible with the
remote CPU and runtime. Inspect the user service first. Use only SSH
destinations you administer, with keys and host verification configured.
SSH runs in batch mode. The remote host needs Bash, systemd, procfs,
`flock` and GNU coreutils.

```sh
"$bin" deploy --check host-a
"$bin" deploy host-a host-b
```

For a system installation add `--system` and use an administrative
SSH account with UID 0. Health checks run as the configured service
user. The command expects the binary path and arguments written by
the native installer. It leaves the unit file unchanged.

The check compares the active PID's executable to the installed binary
and obtains the device PeerId from the live control socket. The upgrade
stages the running CLI executable on the same filesystem, verifies its
SHA-256, keeps the previous executable by hard link and replaces it
atomically. It restarts the unit and checks for a new PID using the
expected executable with the same device identity. This confirms local
startup only. Inspect `status` and `graph` for peer connectivity.

If restart or the identity check fails, the remote script attempts to
restore the previous executable and restart it. The command stops at
the first failed host. Earlier successful hosts keep their upgrades.
Rollback covers the executable only. Back up the workspace before any
version change that could migrate data. A power loss or forced process
termination can interrupt rollback. In that case inspect the journal
and any remaining `.fabric-rs-upgrade.*` directory next to the binary.

### Test the SSH upgrade in isolation

From the repo root run `tests/interop/ssh.sh` as a non-root user.
The lab uses Docker, a local Alpine image, strip and Ubuntu's OpenSSH
client and server binaries. It runs a disposable daemon and a service
manager stand-in inside a container with only loopback. The client
pins an ephemeral host key and connects via `docker exec`. No host
port is published. The lab forces a failed restart, checks the original
binary after rollback, upgrades successfully and immediately inspects
the same PeerId. This covers user-service SSH transport.

### Test the system service in a disposable VM

Run `tests/interop/systemd.sh` as an ordinary user on x86-64 Ubuntu.
Set `FABRIC_VM_KERNEL` to a readable, trusted Linux kernel with built-in
TUN, cgroup v2, devtmpfs and gzip initramfs support. The lab used
Ubuntu 7.0.0-48-generic and systemd 259. It uses software emulation
with a 2 GiB guest, no disks and no external NIC. No KVM access or
host service changes are needed.

```sh
FABRIC_VM_KERNEL=/path/to/vmlinuz tests/interop/systemd.sh
```

The script expects `qemu-system-x86_64` with the pc machine,
standard Linux build tools, cpio, gzip, static BusyBox, systemd,
systemd-resolved, D-Bus, polkit, PAM, GNU coreutils and OpenSSH
client and server binaries. For an unpacked QEMU build, set
`FABRIC_VM_QEMU` to the executable and `FABRIC_VM_BIOS` to a directory
containing the PC BIOS and Linux boot ROMs. The image includes
fresh SSH keys and lab accounts. Run the outer script only. The
guest scripts depend on the disposable root filesystem it generates.

The guest installs two circles, inspects mounts from inside the
service namespace and queries `desk.fabric` and `backend.labnet` through
resolved on separate links. Both circles sign the same IPv4 addresses.
The crossed names must fail. A second Rust process joins the team on
another local subnet. The guest checks its DNS address, pings across
both translated interfaces and compares a 64 KiB TCP transfer. The
same account outside the service must fail to change that route.
The lab upgrades the system service over private loopback SSH using
a tagged copy of the same build as the old executable. A guest unit
drop-in rejects the replacement on the first attempt. The lab requires
the original executable inode and healthy PeerId after rollback. It
then removes the drop-in and checks the successful replacement's bytes,
new PID and PeerId. A final restart with `--no-tun` checks
capability removal and cleanup of both interfaces and DNS routes. Two nodes must sync
by IP with the guest's resolver configuration absent. Finally the
guest disables the service and checks socket cleanup.

### Replace a Go service and restore it inside the VM

```sh
FABRIC_VM_KERNEL=/path/to/vmlinuz tests/interop/systemd.sh swap
```

This variant builds `../fabric/cmd/fabric` with Go in read-only module
mode. The guest generates fresh credentials. Go gets its own copies of
the device key, certificate and listener configuration. The two services
take turns using the same PeerId, TCP port, TUN interface and resolver
route. Go runs with Vault and Astral disabled. This checks networking
and identity continuity. It does not migrate application stores.

One Rust peer and one Go peer stay online. The first must authenticate
and sync anew on every transition. The second must see the expected
implementation behind the original PeerId. The guest checks the DNS
addresses of all three nodes, route cleanup on stop and SHA-256 hashes
of Go's three inputs before restarting it. The guest then runs a failed
trial and a timed trial. The second trial adds public announcements
through a read-only configuration bind. The guest imports the resulting
mesh snapshot, starts and restarts the imported gate using the package
path and checks both application sockets. It verifies the
input hashes again and returns to Go. Look for `FABRIC_SERVICE_OK` before
the disposable guest shuts down.

## Trial a single-circle gate with an existing Go identity

This is a temporary relay and admission queue trial. The Go daemon
must be stopped while Rust uses the identity. The Rust mesh reads Go
inputs and persists its own signed history in a separate directory.
Vault and Astral are offline here for the duration. Their databases
are never opened by Rust. Keep an independent management route and
a second working gate. Schedule a quiet interval without enrollments,
revocations or other membership changes. A request still in Rust's
in-memory queue at shutdown will require a retry. Go does not read the
new mesh snapshot. Preserve the snapshot and compare membership changes
before another trial.

For a disposable gate with a stopped daemon, use the following command.
The input must already host a queue and announce reachable endpoints.
The operator PeerId must be a current member verified independently.
The local control socket is inside the separate private store.

```sh
fabric-rs mesh --state "$go_input" --store "$trial/store" \
  --gate-trial "$operator_peer" --seconds 90
# From a second terminal during the trial
fabric-rs status --state "$trial"
```

For a managed host, [gate-trial.sh](../scripts/gate-trial.sh) is specific
to the standard Go system unit and default per-user directories. Stage
the reviewed script, [gate-check.py](../scripts/gate-check.py), a trusted
`fabric-rs` binary and an empty `store` directory together in a fresh
private directory outside Go state. Compare the hashes with the trusted
build before executing anything. Run as the existing service account
through an independent interactive SSH session. The preflight uses
Python 3, curl, ping, iproute2 and systemd-resolved. Check the gate's
identity, another gate, the operator's connection, local application use
and the visible admission queue first.

Two settings cover older Go gates. Set them in the service user's shell
for both the trial and import if needed.

- If Go listens for DNS but its link lacks a system resolver route, use
  `export FABRIC_GO_DIRECT_DNS=1`. This requires `dig`. The check verifies
  the interface address, queries Go directly, compares the answer with
  the operator's overlay address and pings it. Rust still has to resolve
  the operator through the system resolver.
- If Go has no announcements, verify the public TCP and QUIC listeners
  against the original PeerId from another machine. In the private
  staging directory make a copy of Go's `config.json` with only the
  `announce_addrs` array added. Use verified transport multiaddresses
  without a PeerId, or literal public IPs when all configured listener
  ports are reachable. Set `export FABRIC_GATE_CONFIG="$PWD/announced.json"`
  to the absolute path of that copy. The trial and import use a transient
  systemd service with a read-only bind over the input configuration.
  The original key, control socket and roster stay in their usual paths.
  The import check also needs sudo in this mode.

```sh
python3 gate-check.py "$gate_peer" "$operator_peer"
bash gate-trial.sh "$gate_peer" "$operator_peer" "$expected_sha256"
```

The second command asks for sudo and starts the trial. It arms a separate
host timer to start Go after 135 seconds. A transient service conflicts
with Go and is ordered after it. The unit runs as the service user with
read-only access to Go state. Rust exits after 90 seconds, and systemd
limits its runtime to 100 seconds. Both success and failure trigger a
Go restart. When necessary the launcher configures DNS on the temporary
link by index. It installs no persistent polkit rule.

Independently observe the same PeerId and the changing agent from the
operator, check the relay and queue, resolve a peer, ping over the overlay
and confirm Go and its application sockets recover. Local status cannot
prove end-to-end relay transfer. Inspect the system journal for
`fabric-gate-trial.service` and `fabric-gate-restore.timer` if a check
fails. From independent SSH, the recovery command is
`sudo systemctl start fabric.service`. The unit conflict stops the trial
before Go starts. Do not run another instance by hand.

## Keep Rust on a gate after a trial

Use this procedure only for a single-circle, non-owner gate with a
successful trial and no local application workload. The native service
starts Vault and Astral with **fresh stores**. Inventory subscriptions,
mounts, files, hosted subjects, outstanding work and pending admissions
first. Compare catalogs and placements again after peers reconnect.
The installer preserves the Go stores and does not convert them.

On the gate, stage a verified release binary named `fabric-rs`,
[promote-gate.sh](../scripts/promote-gate.sh), `gate-trial.sh`, `gate-check.py` and
`install-systemd.sh` together in a new private directory. Use a direct
SSH connection as the Go service user. Keep the trial directory.
Use independently verified PeerIds and the release SHA-256 digest.
Wait for the trial's recovery timer to finish before cutover. After
confirming Go has recovered you can also stop the timer with
`sudo systemctl stop fabric-gate-restore.timer`.

To go straight from Go to APT, [install the package](apt.md#enroll-a-machine)
first and append `--package` to both commands below. Stage an exact copy
of the packaged executable and use its binary SHA-256. The script checks
the installed package and executable and targets `/usr/bin/fabric-rs`.
Enable unattended upgrades only after verifying the running service.

```sh
bash promote-gate.sh "$gate_peer" "$operator_peer" "$expected_sha256" "$trial/store" --check
bash promote-gate.sh "$gate_peer" "$operator_peer" "$expected_sha256" "$trial/store"
```

The first command checks the live Go service and runs `import-gate
--check`. The second requests sudo, installs the executable and DNS
rule, and arms a three-minute host timer before stopping Go. As the
service user, `import-gate` verifies the signed Go and trial histories
together, copies the device key locally, keeps the pins, listeners and
announcements, and sets the specified member as queue administrator.
It atomically publishes a new workspace at `~/.local/share/fabric-rs`.
It refuses an existing destination. The original Go state stays in
`~/.config/fabric`.

The two units conflict and have an explicit stop/start order. The
installer checks the PeerId, relay, queue, announcements, application
sockets, operator sync, DNS route and overlay ping before committing the
boot change. After success, Rust stays enabled and Go stays installed
but disabled. The timer ends at cutover. Later failures remain visible
in `journalctl -u fabric-rs.service`. Check the original PeerId and
agent from another member too.

On failure, check both units and `fabric-cutover-restore.timer` through
independent SSH. Keep any partial installation and its logs for
diagnosis. A second first-install attempt will refuse an existing binary,
unit or workspace. For a later manual rollback, first reconcile membership
changes and any new application writes. Go cannot read the Rust stores.

```sh
sudo systemctl disable --now fabric-rs.service
sudo systemctl enable --now fabric.service
systemctl is-active fabric.service
resolvectl domain fabric0
```

## Let the system service register its DNS route

When TUN and DNS are enabled, the daemon tries to register its own
overlay IP as the resolver for `~fabric` on `fabric0`. If the journal
reports a permission error and the machine uses systemd-resolved and
polkit, review the policy for the exact service account first.

```sh
/usr/local/bin/fabric-rs dns setup --user "$(id -un)" --print
```

To install the rule for that account and restart the Rust system unit,
run the following on the dedicated host.

```sh
sudo /usr/local/bin/fabric-rs dns setup --user "$(id -un)"
sudo systemctl restart fabric-rs.service
resolvectl dns fabric0
resolvectl domain fabric0
```

If the service uses another account, pass its name to both setup
commands. The file is `/etc/polkit-1/rules.d/50-fabric-rs-dns.rules`.
It allows the named account in the `fabric-rs.service` system unit to
set DNS servers and domains. These permissions can affect other links.
The rule relies on polkit providing the system unit name. A missing
unit attribute grants nothing. The setup command leaves existing
interfaces alone. Registration occurs when the Rust overlay starts.
To disable the resolver persistently, use
`fabric-rs config --state "$workspace" set --dns off` and restart.
