# APT updates for Fabric

The `fabric-rs` package installs the node and CLI in `/usr/bin`.
An upgrade asks systemd to restart a running system service that uses
this path. Installing the package alone leaves manually installed nodes
and stopped services alone. Workspaces stay under their existing owners.
Repository enrollment and unattended upgrades are separate choices.

## Quick install

On a new Ubuntu amd64 machine, copy the Bash block from the
[public installation page](https://apt.ioa.rocks/dists/install.html)
or the [README](../README.md#install-with-apt). Both use the same
commands. The initial download contains three data files. Compare
the archive fingerprint with a trusted copy of this document before
adding a new package source.

Each machine stores the public key once. APT uses it to verify signed
repository metadata on refresh. Only the publisher needs the private
key to sign a new or refreshed suite. Enrolling another client in an
existing suite requires no release work.

## Optional desktop

On a desktop enrolled in the public canary, use the [desktop commands](../README.md#desktop-client)
to allow `fabric-gtk` through a separate preference file. The original
`fabric.pref` stays unchanged. Existing node-only machines retain their
package restriction. Neither gate suite includes the desktop package.

## Public canary

The [Fabric archive](https://apt.ioa.rocks/) publishes the experimental
`fabric-canary` suite for amd64. Use the canary for testing. The first package was tested on Ubuntu
24.04 and requires glibc 2.39 or newer. From a trusted checkout, use
the following settings in a clean working directory. The fingerprint
was recorded on the signing machine independently of the web server.

```sh
url=https://apt.ioa.rocks
suite=fabric-canary
fingerprint=D9BA8474D45AAB4228C00065EA50F1956C10C51A
curl --proto '=https' -fsS "$url/fabric.gpg" -o fabric.gpg
```

Continue with the enrollment steps below. APT checks the fingerprint
via `Signed-By`. The [signed index](https://apt.ioa.rocks/dists/fabric-canary/InRelease)
lists the publication and expiry times in UTC.

## Enroll a machine

Obtain the repository URL, suite, binary public key file `fabric.gpg`
and full OpenPGP primary fingerprint. Verify the fingerprint independently
of the download server. Use a dedicated hostname because the preference
file gives all other packages from that host priority -1. The key and
fingerprint apply only to this source. A trusted publisher can install
code as root through the package.

Run from the Rust checkout with `url`, `suite` and `fingerprint` set.
The first command writes three files into a new directory for review.

```sh
scripts/apt/source.sh client "$url" "$suite" "$fingerprint"
cat client/fabric.sources client/fabric.pref client/52fabric
sudo install -D -m 0644 fabric.gpg /etc/apt/keyrings/fabric.gpg
sudo install -m 0644 client/fabric.pref /etc/apt/preferences.d/
sudo install -m 0644 client/fabric.sources /etc/apt/sources.list.d/
sudo apt-get update
apt-cache policy fabric-rs
sudo apt-get install fabric-rs
/usr/bin/fabric-rs --version
```

On a machine with a running native system service, use a quiet period
and a management connection independent of Fabric. Check the old and
new builds can read the same state. To move the existing installation
to APT once, run the following commands.

```sh
sudo scripts/apt/adopt.sh
hash -r
systemctl status fabric-rs.service
/usr/bin/fabric-rs status --state "$workspace"
```

The [adoption script](../scripts/apt/adopt.sh) changes only the executable
in the generated system unit. It preserves the service user, workspace,
sandbox and any conflict with Go. It checks the running executable and
original PeerId after restart. A failed first start triggers restoration
of the old unit. After success the old unit and local binary remain beside
their original paths with a `.pre-apt` suffix. Do not run the SSH deployer
or reinstall a local binary over a package-managed node.

For a fresh installation, [enroll the device](circles.md), set up
[DNS permissions](services.md#let-the-system-service-register-its-dns-route)
if needed, then run the system installer once.

```sh
sudo scripts/install-systemd.sh --system --package -u "$(id -un)" -s "$workspace"
```

## Choose how upgrades run

Manual upgrades use `sudo apt-get install --only-upgrade fabric-rs`.
Normal distribution upgrades may also upgrade the package. To opt into
automatic upgrades, use the host's existing unattended-upgrades schedule.

```sh
sudo apt-get install unattended-upgrades
sudo install -m 0644 client/52fabric /etc/apt/apt.conf.d/
apt-config dump | grep -E 'Periodic::|Origins-Pattern'
systemctl list-timers 'apt-daily*'
sudo unattended-upgrade --dry-run --debug
```

Check both periodic list refresh and unattended upgrades are enabled.
If disabled, review the system-wide settings before enabling them with
`sudo dpkg-reconfigure unattended-upgrades`. Removing
`/etc/apt/apt.conf.d/52fabric` removes this source's opt-in. For a
maintenance freeze use `sudo apt-mark hold fabric-rs` and later
`sudo apt-mark unhold fabric-rs`. See the
[Ubuntu unattended upgrades guide](https://documentation.ubuntu.com/server/how-to/software/automatic-updates/)
and [APT archive authentication](https://manpages.debian.org/trixie/apt/apt-secure.8.en.html).

APT does not perform a Fabric health check or roll back an unhealthy
upgrade. Inspect `journalctl -u fabric-rs.service` and the agent string
from an independent member. Check sync, DNS, ping, queue and relay
service on a gate. Scope relay checks to the current systemd invocation
so that earlier reservations cannot mask a problem after restart.

```sh
invocation=$(systemctl show -p InvocationID --value fabric-rs.service)
journalctl --no-pager "_SYSTEMD_INVOCATION_ID=$invocation" -o cat |
    grep -E 'Relay (StatusChanged|ReservationReqAccepted|CircuitReqAccepted)'
```

An enabled relay can still be waiting for peers to reserve slots.
Confirm a fresh reservation and test a circuit before advancing to
another gate. For binary recovery, first confirm the previous
version supports the current data format, then install the exact retained
version interactively with `sudo apt-get install fabric-rs="$previous"`
and hold it. Never roll back the roster or application data as part of
a binary downgrade.

## Build and sign a suite

Build on the oldest supported distribution for each CPU architecture.
Install the Rust toolchain, Git, binutils, dpkg-dev, apt-utils and GnuPG.
Use a clean checkout, set `DEBEMAIL` for the package maintainer and give
each new build a strictly increasing Debian version. Never reuse a version
for different bytes. The package records library dependencies from the
native binary. Use a dedicated archive signing key, separate from all
device and circle keys.

```sh
scripts/apt/build.sh 0.1.0-4
deb=target/deb/fabric-rs_0.1.0-4_$(dpkg --print-architecture).deb
dpkg-deb --info "$deb"
```

The publisher creates a complete index. Include every package that should
remain installable on each refresh. For the public canary, pass both
the node and the [desktop package](https://github.com/ioa-rocks/fabric-gtk#build-a-debian-package).

```sh
desktop_deb=../fabric-gtk/target/deb/fabric-gtk_0.1.0-1_$(dpkg --print-architecture).deb
tests/interop/apt/desktop.sh "$deb" "$desktop_deb"
scripts/apt/publish.sh new-canary fabric-canary "$fingerprint" "$deb" "$desktop_deb"
```

Pass additional paths for older versions and other architectures. Serve
`dists/fabric-canary/`, `pool/` and the public `fabric.gpg` over HTTPS.
Keep the signing key off the server. Use a consistent snapshot on the
server and retain old pool files for clients with cached indexes.
The signed InRelease expires after 14 days. Refresh and sign it before
expiry even if no package changed.

Promote the same node package bytes through separate suites, for example
`fabric-canary`, `fabric-gate-a`, `fabric-gate-b` and `fabric-stable`.
Each gate should subscribe only to its own suite. Verify that the first
gate actually upgraded and can relay before advancing the second.
An offline gate can install a pending update later. Separate suites
support operator-controlled promotion and do not coordinate maintenance
automatically. Keep changes requiring irreversible migrations manual.

## Serve the archive on an existing nginx host

The [site installer](../scripts/apt/nginx.sh) targets an Ubuntu machine
with nginx already serving other sites, a registered Certbot account,
automatic renewal, curl, rsync and gpgv. Set the public DNS record first.
Check that HTTP and HTTPS reach this host. Use an ordinary SSH account
for publication. Run the installer once on that host.

```sh
sudo bash scripts/apt/nginx.sh apt.example.org "$(id -un)"
```

The installer adds a dedicated virtual host. It validates the configuration
before each reload, leaves the ACME HTTP challenge path accessible and
requests a certificate using [Certbot webroot](https://eff-certbot.readthedocs.io/en/stable/using.html#webroot).
It checks the local HTTPS response and removes the new site if setup
fails. An existing site, archive directory or challenge root stops setup.

On the signing machine, use a private GnuPG home and a passphrase-protected
signing key. Back up the key and revocation certificate securely. Record
the full primary fingerprint independently. Refresh each published suite
separately with the same signing key and a new local directory on each
run. For a metadata refresh, use that suite's existing package set.
Reusing the newest canary package for a gate suite promotes it to that gate.
The following example refreshes the canary with both packages.

```sh
export GNUPGHOME="$HOME/.local/share/fabric-apt/signing"
export GPG_TTY="$(tty)"
fingerprint=$(cat "$HOME/.local/share/fabric-apt/fingerprint")
suite=fabric-canary
snapshot=$(mktemp -d)/public
scripts/apt/publish.sh "$snapshot" "$suite" "$fingerprint" "$deb" "$desktop_deb"
scripts/apt/upload.sh archive.example.org "$snapshot" "$suite"
```

The [upload script](../scripts/apt/upload.sh) requires a known SSH host
key. It transfers only the public key, suite and pool. On the server,
the publisher verifies the signature, retains other suites, rejects a
changed archive key or different bytes for an existing package name,
then switches `/srv/fabric-apt/releases/current` atomically. Old snapshots
share unchanged files through hard links. Review disk space and remove
obsolete snapshots manually after confirming the new index. A key change
requires a coordinated trust update with clients before republishing.

Verify the live source with a fresh APT client using the independent
fingerprint. Compare the SHA-256 of the downloaded package to the original
build before enrolling any fleet member. Hosting a suite does not enroll
the host.

## Publish the canary instructions

For `apt.ioa.rocks`, publish the canary first. Then run the following
command with its public key from a trusted snapshot. The publisher
needs Python 3, rsync, SSH and the same unprivileged release account
as a normal upload.

```sh
scripts/apt/guide.sh archive.example.org "$snapshot/fabric.gpg"
```

Edit the installation block in the README and the surrounding page in
`scripts/apt/guide.html`. The publisher checks all three file hashes in
the README, compares the key with the active archive and verifies the
canary signature before switching snapshots. The guide and public
settings live directly under `dists/` outside the signed suite directories.
Updating a suite preserves the guide. Updating the guide preserves the
signed indexes, packages and expiry dates.

## Test locally

```sh
tests/interop/apt.sh "$older_deb" "$newer_deb"
```

Use two locally built packages compatible with Ubuntu 24.04. The harness
uses Docker, OpenSSL, GnuPG, dpkg-dev and apt-utils. The image build
needs network access. The actual client runs with only loopback, a
temporary HTTPS server and a disposable archive key. To also test
migration and service restart, set the same `FABRIC_VM_KERNEL` and optional
QEMU variables as in the [system service VM](services.md#test-the-system-service-in-a-disposable-vm).
The VM has no host disks or external network.

For a separate nginx test, run `tests/interop/apt/site.sh "$deb"`.
A private container exercises the challenge path, HTTPS, two suites,
index replacement and an attempted package overwrite. Local test
certificates and a Docker transport stand in for public ACME and SSH.
