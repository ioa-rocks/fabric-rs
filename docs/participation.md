# Decide what this device shares

A circle administrator controls membership and signed permissions. Your
device can narrow them further. Each circle has its own settings in the
local `node/config.json`. A new admission or a signed Vault policy update
cannot change those settings. Keep the workstation account and its
configuration under your control.

## Join a project circle with limited access

Suppose your home circle has a NAS and a project circle has a device named
`backend`. Both circles can use the default signed subnet
`100.64.0.0/24`. Use the [circle walkthrough](circles.md)
to join under the local label `labnet`. Stop before the first `up`.

Set `state` to the device workspace. Confirm the circle DID, the backend's
PeerId and the exact subnet with the operator. Set `backend_peer` to that
PeerId. Get the full bucket ID from `bucket list` on a trusted device
and set `bucket_id` to its 64 lowercase hexadecimal characters.

```sh
labnet_config() { fabric-rs config --state "$state" --in-circle labnet "$@"; }
labnet_config set --vault-default deny --astral off
labnet_config bucket "$bucket_id" pull --peer "$backend_peer"
labnet_config set --tun on --network 100.64.0.0/24
labnet_config tun-peers "$backend_peer"
labnet_config show
```

Start or restart the node after saving all the settings. A running
daemon keeps its old policy until restart. Regenerate the system unit
when changing the circles or paths it needs. The user unit always
disables TUN. With a TUN-capable system unit and resolved integration,
check both links.

```sh
fabric-rs status --state "$state" --all
resolvectl query -4 nas.fabric
resolvectl query -4 backend.labnet
fabric-rs bucket --state "$state" --in-circle labnet list
```

After the approved bucket appears, choose local placement separately.
For example, to keep a complete local copy without serving other peers,
run the following command.

```sh
fabric-rs bucket --state "$state" --in-circle labnet place "$bucket_id" full
```

For network access only, use `labnet_config set --vault off --astral off`.
These switches stop the circle's application services. Local offline
Vault commands still enforce the saved bucket rules.

## Vault rules

| Local access | Accept metadata | Fetch bytes | Publish edits or serve peers |
| --- | --- | --- | --- |
| `deny` | No | No | No |
| `metadata` | Yes | No | No |
| `pull` | Yes | Yes | No |
| `share` | Yes | Yes | Yes |

These are upper bounds. Signed scopes and placement still apply.
The compatibility default is `share`, including for new circles. New
remote buckets start with placement `none`. Set `--vault-default deny`
before connecting if every bucket needs explicit consent. Two buckets
with the same name have different IDs. You can still administer the
circle while declining a bucket on this device.

- `labnet_config bucket "$bucket_id" share --peer "$backend_peer"` replaces
  the entire rule. Repeat `--peer` for each trusted direct peer. Omitting
  it allows all peers with sufficient signed rights, including future
  admissions. `labnet_config forget-bucket "$bucket_id"` restores the default.
- Pull and metadata modes suppress outgoing snapshots, placement and
  holder reports, and file serving. A download still reveals the request
  to its source. Peers may send unsolicited data. The local rule controls
  acceptance and direct exchanges. A recipient can redistribute a copy.
- Tightening a rule preserves existing data and placement. Vault skips
  reclaim when it cannot check all buckets. For deduplicated content it
  remembers the bucket IDs associated with each hash. If any recorded
  bucket forbids sharing with a peer, Vault withholds those bytes and
  custody reports from that peer even under another ID. The first upgrade
  seeds this history from current heads and retained versions.

## TUN and DNS

Home uses `fabric0` and `.fabric` by default. If another local service
owns `fabric0`, use `config set --home-tun-slot 1 --dns-suffix labnet`
on the home workspace to select `fabric1` and `.labnet`. Choose distinct
listener ports and a free subnet. The slot stays reserved when allocating
secondary interfaces, including after restart. You can also pin its subnet
with `config set --network` without `--in-circle`. Each secondary needs
`--tun on` and a pin for the exact signed subnet. It keeps its own numbered
interface across restarts and uses the local label as its DNS suffix.
For a local label of `team`, set `--dns-suffix labnet` to use `backend.labnet`.
Choose a distinct single label that won't shadow an existing DNS zone.
The device registers each zone as a route-only domain on its link.
Check `resolvectl status` for registration. A running DNS listener alone
doesn't establish that the system resolver accepted it.

### When two circles use the same addresses

Pass the circle's **signed** subnet to `--network`. Fabric chooses the
local representation at startup. If home already uses `100.64.0.0/24`
and the next range is free, a project peer signed as `100.64.0.3/24`
resolves as `100.64.1.3` here. Its host number stays 3. This also
applies to this device's own project address. Use `backend.labnet` in
applications. A numeric address copied from another machine can refer
to a different peer here.

`fabric-rs status --state "$state" --all` shows each member's signed
`ip` and the `local_ip` available through the active interface. A null
`local_ip` means there is no local assignment for that peer. It does
not report whether the peer is online.

Home keeps its original subnet. Each secondary reuses its saved subnet
if free, otherwise tries its signed subnet, then the first free range
of the same size in `100.64.0.0/10`. Fabric checks non-default routes
in the Linux main IPv4 table and reserves home and other saved ranges.
The home workspace keeps these choices by circle DID in
`store/overlay-networks.json`, including disabled and retired circles.
Check local firewall rules if an address changes after a restart.

Translation covers IPv4 TCP, UDP and ICMP. Other IP protocols are
dropped on translated links. Applications that embed numeric addresses
in their data need to account for local addressing. Peers still exchange
the signed addresses over the same TUN protocol.

A pin mismatch, an occupied home subnet or an exhausted pool prevents
the affected overlay from starting. A duplicate DNS suffix skips the
later overlay. The mesh can still run. `--dns off`
keeps the bridge without its resolver. Startup flags `--no-tun`,
`--no-dns` and `--no-vault` apply to all circles.

The TUN peer list filters both packet directions and local DNS answers.
`labnet_config tun-peers --all` restores access for all admitted TUN peers.
An allowed peer can reach services listening on the overlay address.
Use the host firewall for port restrictions. The circle admin still
controls names, address assignments inside the pin and membership.
An admin can revoke access or cause naming conflicts. Pin PeerIds
independently of names when selecting trusted machines.
