# Delegate circle administration and issue worker keys

Start with the [loopback circle](circles.md). These examples reuse
`bin`, `lab`, `addr` and the owner workspace at `$lab/desk`. Use new
output paths each time. Keep the generated keys private.

## Appoint an administrator

An administrator signs new admissions with its device key. It needs no
copy of the encrypted owner key. Only appoint a device you trust to
enroll other devices. Keep its key safe while the node is offline too.

```sh
admin=$("$bin" device --state "$lab/admin")
"$bin" circle admit --state "$lab/desk" "$admin" --name admin \
    --role admin --delegate-subnet 100.64.0.128/26 --gate "$addr" \
    --out "$lab/admin.bundle"
"$bin" join --state "$lab/admin" --listen /ip4/127.0.0.1/tcp/0 \
    "$lab/admin.bundle"

child=$("$bin" device --state "$lab/child")
"$bin" circle admit --delegated --state "$lab/admin" "$child" \
    --name child --ip 100.64.0.130 --gate "$addr" --out "$lab/child.bundle"
"$bin" join --state "$lab/child" --listen /ip4/127.0.0.1/tcp/0 \
    "$lab/child.bundle"
"$bin" up --state "$lab/child" --no-tun
```

The assigned address is `100.64.0.130/24`. The smaller range restricts
allocation. Everyone routes the same circle subnet. The owner reserves
the range in local history, including after removal. Without a delegated
range use `--no-overlay` or a scope without `tun` on the child's admission.

Each proof includes its parent. The verifier checks up to eight links
and intersects their validity windows. Only the owner can appoint an
administrator through this CLI. Add `--delegated` to `circle renew`,
`circle expiring` or `circle revoke` to act on admissions issued by this
administrator. A delegated removal is limited to descendants of its
signing proof. Removing an administrator withdraws the children too.
Restoring that administrator leaves old child proofs invalid.

## Change permissions and renew

Use `--scope` on `circle admit`, `queue approve` and `circle renew`.
Choose `mesh` for membership alone or a comma-separated selection of
`vault`, `astral` and `tun`. Membership is always included. `full`
includes all three families and requires a subnet. A new gate has
fixed membership and hosting permissions. Changes to local TUN rights
or addresses require restarting the overlay.

```sh
"$bin" circle renew --state "$lab/admin" --delegated "$child" \
    --scope vault,tun --ip 100.64.0.131 --out "$lab/updated.bundle"
"$bin" circle expiring --state "$lab/desk"
"$bin" circle expiring --state "$lab/desk" --days 30 --renew
```

The report defaults to live admissions past half of their effective
lifetime. Batch renewal writes one roster for mesh sync. It skips
removed, expired and other issuers' devices. Renew the parent first
when its expiry limits the child's lifetime. For offline handoff use
individual renewal and transfer the new bundle.

## Bring your own Astral signing key

A standalone caller can keep its private key and receive a signed public
grant. Start only the [loopback desk](circles.md#enroll-two-devices-on-loopback)
with `--listed` added to `up`. Use a disposable workspace. Set `issuer` to
the circle DID printed by `circle init` and `addr` to the full listening
address including the PeerId. Confirm both independently with the host.

On the caller, create a fresh key in an empty directory. The `device`
command only generates a key here. There is no join or daemon.

```sh
bin=./target/debug/fabric-rs
aud=$("$bin" device --state "$lab/caller")
echo "$aud"
```

Send only the DID to the owner. Never send `identity.key`. A dedicated
key per relationship also lets the owner revoke one without affecting
another. On the owner, confirm the DID and issue a publish-only grant.

```sh
inbox=subject:demo/inbox
"$bin" astral --state "$lab/desk" subject "$inbox" --delivery board
"$bin" circle grant issue --state "$lab/desk" --aud "$aud" \
    --resource "$inbox" --verb publish --days 1 --out "$lab/inbox.cbor"
```

Return the CBOR file. It contains signed terms including the audience
and subject, so keep the metadata private. Before connecting, the caller
can require a direct grant for exactly one subject and verb.

```sh
"$bin" astral check-grant --identity "$lab/caller/identity.key" \
    --issuer "$issuer" --grant "$lab/inbox.cbor" \
    --subject subject:demo/inbox --verb publish
```

This offline check verifies the issuer, local key, signature, validity
period and scope. It rejects wildcards and extra permissions. The result
includes `revocations_checked: false`. Only a live operation tests whether
the gate still accepts the grant. To publish, run

```sh
"$bin" astral worker --identity "$lab/caller/identity.key" \
    --issuer "$issuer" --grant "$lab/inbox.cbor" --gate "$addr" \
    append subject:demo/inbox hello --kind message --id demo-1
```

The caller checks the proof against the expected circle and local key.
The listed gate must host the subject itself. It checks the signed request,
scope and current authority. This grant permits repeated publishes until
expiry or revocation. Use `circle grant revoke` with the printed grant ID.
Allow time for the running gate to learn the revocation.

`issue --aud --resource --verb` aliases `share --to --res --verbs`.
Both sign the same statement. Standalone Astral uses direct proof of key
possession. [Checking a foreign circle admission](circles.md#check-a-grant-between-circles)
uses an additional chain. Never use a circle owner's secret as a worker key.

## Delegate publisher management for one board

Use this Rust experiment when Bob has a hosted inbox and should decide
who can post. The provider gives him a management grant once. He can
issue publish-only grants locally and withdraw them through the listed
gate. Use a separate read grant for Bob to fetch messages.

Start a disposable listed desk as above. Set `issuer` to its circle DID
and `addr` to the full address with PeerId. For a single-machine test
the examples use a common temporary directory. On separate machines,
each person keeps their own private key. Exchange only verified public
DIDs, connection details and public CBOR proofs.

```sh
# Bob and Alice each generate a dedicated signing key.
bob=$("$bin" device --state "$lab/manager")
alice=$("$bin" device --state "$lab/publisher")

# Provider. Create a fresh board and bind Bob's authority to this journal.
inbox=subject:demo/hosted
"$bin" astral --state "$lab/desk" subject "$inbox" --delivery board
journal=$("$bin" astral --state "$lab/desk" board-read "$inbox" |
    python3 -c 'import json,sys; print(json.load(sys.stdin)["journal"])')
"$bin" circle grant issue --state "$lab/desk" --aud "$bob" \
    --resource "$inbox" --verb publish --delegate-board "$journal" \
    --days 30 --out "$lab/manager.cbor"

# Bob. Keep alice.cbor to withdraw this grant later. Give Alice a copy.
"$bin" astral delegate --identity "$lab/manager/identity.key" \
    --issuer "$issuer" --grant "$lab/manager.cbor" --subject "$inbox" \
    --aud "$alice" --days 7 --out "$lab/alice.cbor"

# Alice. Repeat after withdrawal to check denial.
"$bin" astral worker --identity "$lab/publisher/identity.key" \
    --issuer "$issuer" --grant "$lab/alice.cbor" --gate "$addr" \
    append "$inbox" hello --kind message

# Bob. The host must be reachable for withdrawal.
"$bin" astral worker --identity "$lab/manager/identity.key" \
    --issuer "$issuer" --grant "$lab/manager.cbor" --gate "$addr" \
    board-withdraw "$inbox" "$lab/alice.cbor"
```

The manager credential cannot directly read or append. A manager can
authorize a publisher key they control. Publishers cannot delegate. Each
grant expires no later than its parent. Deleting and recreating the board
invalidates both levels. Old clients and hosts need an upgrade for this
board resource type and withdrawal operation.

Withdrawal targets one signed grant, even if the same person has another.
It preserves stored messages and independent access, including any
ordinary subject grants. The host records the withdrawal in its board
database before acknowledging. Retry the same request if the response
is lost. A database rollback can lose withdrawals. Keep one authoritative
host per journal and review withdrawals before restoring a backup.

The host retains up to 4,096 unexpired withdrawals per manager grant.
At the limit or after a lost key, the provider can use `circle grant revoke`
on the manager grant ID. Once the gate learns the revocation, all its
child grants stop working. Reissue a fresh parent to resume management.

## Issue an Astral worker key

```sh
"$bin" circle grant new --state "$lab/desk" --device --label jobs \
    --res 'subject:queues/*' --verbs claim,ack --out "$lab/jobs.key"
"$bin" circle grant check --state "$lab/desk" "$lab/jobs.key" \
    --subject subject:queues/next --verb claim
"$bin" circle grant list --state "$lab/desk"
```

The first column is the signed statement ID. Revoke with
`circle grant revoke --state DIR ID` using the full ID or an unambiguous
prefix of at least eight hex digits. Check the key again to verify denial.

A device sub-key defaults to 30 days, capped by the device's proof.
Omit `--device` for a direct owner grant, valid for 90 days by default.
Select a shorter or longer window with `--days` (1 through 400).
Supported verbs are `claim`, `ack`, `publish` and `read`. Quote patterns
to avoid shell expansion. An optional trailing star matches a prefix.

The Go-compatible JSON file includes a plaintext signing seed. It is
created with mode 0600. The issuer records public proofs and labels in
`node/grants.cbor`. The local check verifies the seed, signed terms,
current roster and revocations. A listing reports issuance history.
Use a check for the particular operation. See [Astral delivery](astral.md)
for signed claims and replies. A worker can use a member's daemon
or [dial a listed gate directly](astral.md#run-a-standalone-worker).
Pass `--gate MULTIADDR` to `grant new` to include a gate hint.

[Owner rotation](circles.md#rotate-the-owner-key) also applies to worker
proofs. A gate rechecks cached grants against the signed key history.
A compromised signer loses its grants and its revocations, so check
older grants again after a compromise. A clean rotation lets earlier
grants run until expiry or revocation.
