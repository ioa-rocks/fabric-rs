# Run a native gate

A gate can receive introductions, manage pending requests and relay
traffic. It needs its device key and a signed admission. Keep the owner
seed and the owner's passphrase on the operator machine. Use the
[circle walkthrough](circles.md) to initialize an owner workspace
first. The examples assume `bin=./target/debug/fabric-rs` and point
`owner`, `gate` and `leaf` at separate private workspaces.

## Host the queue on the owner

For a two-device setup without a separate gate, start the owner with
`up --state DIR --queue --no-tun`. The applicant uses the owner's
listening address as its gate pin in the [request workflow](#admit-an-applicant).
On the owner, use `queue --state DIR list` then
`queue --state DIR approve FINGERPRINT` or
`queue --state DIR deny FINGERPRINT`. With this configuration queue
management is available only through the local control socket.

## Enroll a separate gate

1. On the gate, run `"$bin" device --state "$gate"`. Send its DID to
   the owner over a trusted channel.
2. On the owner, verify the DID and issue a gate-only admission.

   ```sh
   "$bin" circle admit --state "$owner" --role gate --name gate \
       --out gate.bundle "$gate_did"
   "$bin" circle list --state "$owner"
   ```

   Record the circle DID, the operator device's PeerId and the gate
   PeerId. Each device line starts with its name, DID and PeerId.
   Send only `gate.bundle` to the gate and verify the circle DID.
3. Install and start the gate. Replace the example IP with its reachable
   address. `--announce` takes a direct transport address without a
   PeerId. Repeat for TCP and QUIC as applicable.

   ```sh
   "$bin" join --state "$gate" gate.bundle
   "$bin" up --state "$gate" --no-tun --queue-admin "$operator_peer" \
       --relay --announce /ip4/192.0.2.10/tcp/4517 \
       --announce /ip4/192.0.2.10/udp/4517/quic-v1
   ```

   For an isolated loopback trial on one machine, install with
   `--listen /ip4/127.0.0.1/tcp/4517`, announce only that address and
   use `--listen /ip4/127.0.0.1/tcp/0` for the other devices.
4. On the operator, set `pin` to the gate's complete `Announcing`
   address, including `/p2p/PEER_ID`. Check the PeerId against the
   roster and start the node.

   ```sh
   "$bin" up --state "$owner" --pin "$pin" --no-tun
   ```

   Use another terminal to run `"$bin" status --state "$owner"`.
   Verify the gate appears with an authenticated link. The command
   returns JSON with the effective roster, active links, ping and
   sync indicators, listeners and overlay status.

## Save settings across restarts

For the same gate and operator, save the settings once. The gate needs
its own workspace. Run the pin command on the operator's device.

```sh
"$bin" config --state "$gate" set --tun off --queue "$operator_peer" \
    --relay on --announce /ip4/192.0.2.10/tcp/4517 \
    --announce /ip4/192.0.2.10/udp/4517/quic-v1
"$bin" config --state "$gate" show
"$bin" config --state "$owner" add pin "$pin"
```

Start each node with `up --state DIR`. Use `status --state DIR` for
the live settings. Changes to `node/config.json` take effect at the next
startup. The CLI locks the workspace and checks the entire update before
replacing the file. It preserves enrollment details and other config fields.

- `set` accepts `--queue local`, `--queue PEER_ID` or `--queue off`.
  The queue always makes the node listed. To return to dark mode set
  both `--queue off` and `--listed off`.
- `--listed`, `--tun`, `--dns`, `--relay` and `--vault` accept `on` or
  `off`. Turning TUN and DNS on requests them where supported and
  authorized by the admission.
- Each of `--listen`, `--pin` and `--announce` replaces its entire list.
  Repeat an option for multiple entries. To change one entry use
  `add pin ADDR`, `remove pin ADDR`, `add announce ADDR` or
  `remove announce ADDR`. Disable the relay before removing its last
  announcement.
- At startup, extra pins and announcements extend the saved lists.
  An explicit `--queue` or `--queue-admin` selects the operator for that
  launch. The `--no-tun`, `--no-dns` and `--no-vault` flags disable
  the respective services for that launch.

## Announce a gate by name

If the gate has fixed listener ports, set a hostname or IP instead of
listing each transport. Confirm that you control the hostname and that
it points to this gate. Before saving a new endpoint, `config` uses
a temporary libp2p identity to check which device answers. If a different
PeerId answers, the entire edit fails. Correct the address or add
`--force` to accept that mismatch explicitly. An offline or unreachable
gate produces a warning and the settings are saved. Checks share a
five-second deadline. They cover new endpoints at edit time. They
cannot attest future DNS changes or every address behind a name.

```sh
"$bin" config --state "$gate" set --announce gate.example.org
"$bin" announce-txt --state "$gate" gate.example.org
```

Publish the printed TXT record under `_fabric.gate.example.org` and the
address records at `gate.example.org`. Restart the native gate. Verify
the `announced` array with `status --state "$gate"`. The signed record
includes DNS multiaddrs and resolved IPs for each matching TCP or QUIC
listener. The node refreshes DNS at startup and every five minutes. If
the lookup fails, it keeps the hostname and drops its old IPs. Explicit
IP announcements remain. Use a full multiaddr for port translation or
if a listener uses port zero.

The `request` workflow below accepts `--gate gate.example.org` in
place of a direct pin. It requires a reachable IPv4 endpoint and uses
port 4517 unless you specify `host:port`. The operator should separately
confirm the circle DID and device fingerprint.

## Admit an applicant

On the new device, supply the independently verified circle DID and
gate address. The request waits for up to five minutes by default.

```sh
"$bin" request --state "$leaf" --gate "$pin" --circle "$circle_did" --name leaf
```

Compare the full fingerprint on the applicant and operator devices
through a trusted channel. The gate holds the request, and the owner
CLI signs the admission locally. On the operator run

```sh
"$bin" queue --state "$owner" --gate "$gate_peer" list
"$bin" queue --state "$owner" --gate "$gate_peer" approve "$fingerprint"
```

Use `deny` in place of `approve` to refuse a request. Approval accepts
`--no-overlay`, `--ip` or `--role gate` as appropriate. Upon approval
the applicant installs its admission. Start it with
`"$bin" up --state "$leaf" --no-tun`. Wait for authentication, sync
and a `Reserved` circuit address.

## Discovery and access

- `announce-txt --state DIR gate.example.org` prints a Go-compatible
  DNS TXT record. Publication is a separate operator action. When
  published, `request --gate gate.example.org` looks up
  `_fabric.gate.example.org.` and tries IPv4 QUIC and TCP on port
  4517. Use `host:port` to override the port. The independently supplied
  `--circle` remains required.
- The default node is dark. `--listed` accepts inbound introductions
  for 30 seconds. `--queue-admin PEER_ID` implies listed mode and
  enables `/fabric/join/1` and `/fabric/queue/1`. Only the pinned
  operator on an authenticated member connection can manage requests
  remotely.
  The submitted device key must match the transport identity.
- A listed node with Astral hosting authority also accepts
  [standalone workers](astral.md#run-a-standalone-worker) for subjects
  hosted there. A verified worker grant can keep a connection open
  beyond the grace window. It gives no membership or relay privileges.
- `--relay` requires an announced address. Serving a circuit or taking
  a reservation requires a current member authenticated on that
  connection. A gate serving other nodes makes no reservations for
  itself. Its roster survives restart.
- Budget bandwidth for sustained transfers. When a direct path cannot
  be established, an authenticated pair can keep TUN and file traffic
  on the relay. The gate advertises the largest wire values for bytes
  and duration. Reservation expiry, setup rate limits and simultaneous
  circuit limits still apply. Disabling relaying stops new service
  after the next restart.
- The queue holds at most 128
  requests in memory for one hour. A gate restart clears pending
  requests and uncollected replies. Signed admissions stay in the
  roster. A device that missed delivery can receive a renewal bundle.
  The control socket lives in the private `store/` directory and is
  restricted to the same user. Do not share the workspace.
