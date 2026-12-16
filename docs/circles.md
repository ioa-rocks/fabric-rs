# Manage a native circle

A workspace holds one device, its home circle and optional secondary circles. Start in empty directories
outside any existing Go state. Use separate directories on the same
machine only for testing. Run `cargo build --locked` first.

## Enroll two devices on loopback

In the first terminal, create the circle and start its node. The CLI
prompts for the new owner passphrase twice. Keep it safe. Subsequent owner
signatures require that passphrase.

```sh
bin=./target/debug/fabric-rs
lab=$(mktemp -d)
echo "$lab"
"$bin" circle init --state "$lab/desk" --name lab --device desk \
    --listen /ip4/127.0.0.1/tcp/0
"$bin" up --state "$lab/desk" --no-tun
```

In the second terminal set `lab` to the printed directory and `addr` to
the entire address after `Listening`, including the final PeerId.

```sh
bin=./target/debug/fabric-rs
device=$("$bin" device --state "$lab/leaf")
"$bin" circle admit --state "$lab/desk" --name leaf --gate "$addr" \
    --out "$lab/leaf.bundle" "$device"
"$bin" join --state "$lab/leaf" --listen /ip4/127.0.0.1/tcp/0 "$lab/leaf.bundle"
"$bin" up --state "$lab/leaf" --no-tun
```

Both processes should print `Authenticated` and `Sync`. Ctrl-C stops
each process. The port in this example is ephemeral. Use a stable
address for a persistent bootstrap. On separate machines transfer the
device DID to the owner, verify it with the device operator, and send
back the bundle over a trusted channel. The bundle determines the
trusted circle root, network and bootstrap pins. Verify the circle DID
with the owner before installing. A pinned peer must prove membership
before receiving a roster.

## Operate the circle

- `circle list --state DIR` shows the current roster with DIDs, PeerIds,
  fingerprints, overlay addresses and expiry times in Unix seconds.
  Owner status refers to the local copy of the key.
- For `renew`, `revoke` and `restore`, use a DID, an exact device name,
  or a PeerId or fingerprint prefix of at least eight characters.
  The match must be unique across retained devices, including removed
  ones. If a name was reused, use the DID. Revoking this device always
  requires its full DID. A new admission also needs the full DID.
- `circle init --subnet CIDR` sets the network. The default is
  `100.64.0.0/24`. Use `--subnet ''` to omit the overlay. Default
  listeners use TCP and QUIC port 4517 on IPv4 and IPv6. Repeat
  `--listen` to override them. See the [overlay notes](../README.md#ipv4-overlay-and-dns)
  before running with a real TUN.
- `circle admit` allocates the first unused host or accepts `--ip IP`.
  Recorded names and addresses stay reserved even after removal. A
  `--role gate` admission grants only membership and hosting. The
  separate `--gate` option supplies an address to dial, including the
  PeerId. Repeat it for multiple bootstrap peers.
- `circle renew --state DIR --out FILE DID` issues a fresh admission
  preserving the previous terms unless you specify `--scope` or `--ip`. Deliver it with `join --state DIR FILE`
  if the recipient cannot sync. A renewal does not replace local
  listeners or pins.
- `circle revoke --state DIR DID` records a permanent removal.
  `circle restore --state DIR --out FILE DID` explicitly acknowledges
  the known removals. Deliver the restored bundle to the device.
  A connected member can receive its own signed removal or its
  administrator's removal before the link closes. A withdrawn device
  requires a fresh admission before the affected circle can restart.
- `circle passphrase --state DIR` changes this copy's passphrase. For
  automation, supply private one-line files via `--passphrase-file`
  and `--new-passphrase-file`. Keep them separate from the workspace.
- `circle export --state DIR --out FILE` exports the encrypted owner
  seed and signed roster. Import with `join --state NEW_DIR --owner-name NAME FILE`.
  Anyone who can decrypt this file holds the signing key for that epoch.
  Removing their device or changing another copy's passphrase cannot
  take that authority away. Coordinate allocations between owners and
  sync before issuing new admissions. Offline owners can conflict.

## Use several circles

A local label selects an independent circle on a device. Omit
`--in-circle` for the home circle. The label `home` is reserved.
`circle held` prints each local label, stable circle DID and whether
the circle is enabled at startup. A name from the signed bundle can
differ from your local label. Confirm the DID with the owner.

In the two-device lab, stop both Rust nodes and create a second circle
using a separate loopback listener. Choose an unused port.

```sh
"$bin" circle init --state "$lab/desk" --in-circle team --name team \
    --device desk --listen /ip4/127.0.0.1/tcp/4527
"$bin" circle held --state "$lab/desk"
"$bin" up --state "$lab/desk" --no-tun
```

In a second terminal, use `status` to read the local PeerId. Set
`team_addr` to `/ip4/127.0.0.1/tcp/4527/p2p/PEER_ID` with that ID.
Use the secondary listener even though both circles share a PeerId.

```sh
"$bin" status --state "$lab/desk" --in-circle team
device=$("$bin" device --state "$lab/leaf")
"$bin" circle admit --in-circle team --state "$lab/desk" "$device" \
    --name leaf --gate "$team_addr" --out "$lab/team.bundle"
"$bin" join --state "$lab/leaf" --in-circle work "$lab/team.bundle"
"$bin" circle held --state "$lab/leaf"
"$bin" up --state "$lab/leaf" --no-tun
```

Each `up` process holds the device key lock once and starts a separate
libp2p swarm per enabled circle. By default secondary circles listen on
ephemeral ports. Use fixed, distinct ports for stable secondary gates.
Home command-line options for listing, relay, pins and queues apply
only to the home circle. Use `config --in-circle LABEL` for each
secondary gate. All circles share a PeerId, so members of both can
correlate the device. Before first startup, review the [local participation
rules](participation.md) for bucket access, Astral and per-circle TUN
and DNS. Secondary overlays require an explicit subnet pin.

Each secondary circle has its own roster, settings, encrypted owner
key if present, Vault catalog, Astral journal and local sockets under
`DIR/circles/LABEL/`. Use `--in-circle LABEL` with `circle`, `join`,
`request`, `status`, `graph`, `config`, `announce-txt`, `queue`, `bucket`
or local `astral` commands. For SDK clients, select that circle's
`store/vault` or `store/astral` socket directory. Keep external Vault
folders, mounts and roots separate. Preserve hard links when backing
up the device identity.

Restart after adding a circle. Stop the node and use
`circle retire --state DIR --in-circle LABEL` to disable a secondary
circle locally. Use `circle resume` with the same options to enable
it again. Both preserve keys and data. Use owner revocation to remove
access. A secondary circle that loses its admission stops on its own.
Loss of the home admission stops the process. The Go-input `mesh`
command still reads only the home circle.

## Check a grant between circles

Use the two-circle lab above. The resource owner signs a public
statement to the team's stable DID. Confirm the DID with the recipient.
Only the issuer needs the owner passphrase.

```sh
recipient=$("$bin" circle held --state "$lab/desk" | awk '$1 == "team" { print $2 }')
"$bin" circle grant share --state "$lab/desk" --to "$recipient" \
    --res 'subject:jobs/*' --verbs claim,ack --days 30 --out "$lab/jobs.cbor"
"$bin" circle grant verify --state "$lab/desk" "$lab/jobs.cbor" \
    --res subject:jobs/inbox --verb claim
"$bin" circle grant list --state "$lab/desk"
```

The CBOR file contains the signed grant and any required owner key
history. It contains no seed. To revoke, run `circle grant revoke ID
--state DIR` in the issuing circle using the printed ID. Peers learn
the signed revocation through normal roster sync. Until that happens
an offline check can only use its local records.

Use `--in-circle LABEL` to select a secondary resource owner.
`verify` looks up the recipient by DID among enabled circles and
checks the current admission of this device there. Both chains must
permit the operation in the resource owner's domain.

For a recipient circle you have never joined, supply a signed CBOR
identity chain ending at your local device key. The grant's recipient
DID must anchor that chain. For example, with a public grant and a
separate proof for the same operation, run

```sh
"$bin" circle grant verify --state "$lab/desk" "$lab/foreign-grant.cbor" \
    --identity "$lab/foreign.cbor" --res subject:jobs/one --verb claim
```

This is an offline check. It cannot detect missing foreign revocations
or newer admissions. It still checks the owner's local revocations.
A saved proof cannot override a held roster or a retired circle.
Verification never imports a circle, enrolls a device or starts
replication. Vault and Astral isolate their stores and traffic by circle.

A grant names one subject or bucket. A final `*` matches a prefix.
For `subject:NAME`, choose from `publish`, `read`, `claim` and `ack`.
For `bucket:ID`, choose from `sync`, `write` and `blob`. Write includes
sync. Use a concrete resource with `verify`. Grants default to 90 days
and allow 1 through 400 days. The recipient cannot delegate the grant.

## Renew a lapsed device

Use `circle list --state DIR --lapsed` to see the expired admissions
still available for renewal. The ordinary list includes only live
members. Use `circle renew` for a lapsed device, or `circle restore`
for a device whose old terms were retired by a removal.

The daemon retains expired terms for 400 days. It prunes the Rust
snapshot after loading or merging records and during periodic sync.
The CLI applies the same rule before issuing new terms. The next
roster write drops those expired records from the CLI's copy too.
Removals and handovers are permanent. If the old terms are gone,
issue a fresh admission with the desired name, role and scope. A
previously removed device also needs the owner's explicit approval.

```sh
"$bin" circle admit --state "$lab/desk" --restore --name leaf \
    --out "$lab/leaf-restored.bundle" "$device"
```

## Rotate the owner key

**Before a planned rotation, migrate any peers that still need Go Vault.**
Go Vault verifies policies with the original owner key and cannot
verify signatures from a successor. See [Vault recovery](vault.md#recover-vault-signatures)
for the effect on existing buckets.

Make a private backup of the workspace and check the current roster.
Coordinate with other owners before rotating. Two independent handovers
from the same signer create a fork that peers cannot reconcile automatically.
The current owner key and its passphrase are required, even after compromise.
Losing every usable copy of the current key prevents rotation.

```sh
"$bin" circle list --state "$lab/desk"
"$bin" circle rotate --state "$lab/desk"
"$bin" circle list --state "$lab/desk"
"$bin" circle export --state "$lab/desk" --out "$lab/next.owner"
```

The circle DID stays fixed. Check the new signer and handover count on
each device. Rust keeps the successor key under the same passphrase,
publishes the signed roster and removes the old key file on the rotating
device. Back up the new workspace. Old exports and other devices can
still contain the retired key. If necessary, change the passphrase
before exporting. Share the new owner bundle only with trusted co-owners.

On each other owner device, run `join --state DIR --owner-name NAME FILE`
with the new export. Use the existing device name to retain the device
identity, local configuration and application stores. Ordinary members
learn the handover through sync. A clean rotation preserves admissions,
grants and removals issued through the handover second. Renew expiring
admissions as usual. See [Vault signature recovery](vault.md#recover-vault-signatures)
before bringing new Vault peers online.

If the signing key was exposed, use `circle rotate --compromised` in
place of a clean rotation. This invalidates the retiring key's earlier
statements, including removals. Check for newly eligible devices as
well as withdrawn ones. The rotating device signs its own replacement
admission. Re-admit affected devices with `circle admit`, then install
each new bundle with `join` in its existing workspace. Replace affected
worker grants. Connected devices that lose access stop after learning
the handover. A returning device can learn it from a listed gate that
accepts its connection. A dark gate can refuse the connection outright.

## Persistence and limits

Keep the whole private workspace. The device key is stored in plaintext
at `identity.key`, hard-linked into `node/`. The encrypted owner seed
lives under `node/circles/NAME/` on owners only. The CLI atomically
publishes signed changes to `node/roster.cbor`. The node checks for
changes once per second and merges them with `store/mesh.cbor`. Rolling
back either store may discard membership history.

See [delegation and worker keys](authority.md) for scoped admissions,
batch renewal and grants. The [Go-input mesh](../README.md#run-a-persistent-mesh)
follows key changes in its separate snapshot. Both modes accept up to
16 signed handovers within the frame limits.
A Go owner bundle with a subnet and no
allocation history cannot be imported safely. Device-only bundles
carry no owner key. See [the checklist](../PARITY.md) for remaining work.
