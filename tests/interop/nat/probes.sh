#!/bin/sh
# Only run via ../nat.sh. The container has just a loopback interface.
set -eu
cd /tmp
umask 077
trap 'for log in *.log *.json; do test ! -f "$log" || tail -35 "$log"; done' EXIT
fabric() { /runtime/start /fabric-rs "$@"; }
owner() { fabric circle --state gate --passphrase-file pass "$@"; }
await_line() {
    for i in $(seq 1 100); do
        if grep -q "$1" "$2"; then return; fi
        sleep .1
    done
    echo "Timed out waiting for $1 in $2" >&2
    exit 1
}

# AutoNAT ignores non-global observed addresses. Put a global-scope
# address on lo in the networkless container to exercise that same code.
test "$(ls /sys/class/net)" = lo
addr=192.0.0.9
ip addr add "$addr/32" dev lo
/runtime/start /runtime/nft -f - <<'RULES'
table ip probes {
    chain input {
        type filter hook input priority filter;
        tcp dport { 4519, 4520 } ct state new counter reject with tcp reset
    }
}
RULES
echo disposable >pass
listen=/ip4/$addr/tcp/4517
owner init --name lab --device gate --listen "$listen"
start_gate() {
    /runtime/start /fabric-rs up --state gate --no-tun --no-vault --relay --listed \
        --announce "$listen" >"$1" 2>&1 &
    gate_pid=$!
}
start_gate gate.log
await_line '^Announcing ' gate.log
pin=$(awk '/^Announcing / {print $2; exit}' gate.log)
for role in public private; do
    port=4518
    if test "$role" = private; then port=4519; fi
    id=$(fabric device --state "$role")
    owner admit "$id" --name "$role" --gate "$pin" --out "$role.bundle"
    set -- --listen "/ip4/$addr/tcp/$port"
    if test "$role" = public; then set -- "$@" --listen "/ip4/$addr/tcp/4520"; fi
    fabric join --state "$role" "$@" "$role.bundle"
    /runtime/start /fabric-rs up --state "$role" --no-tun --no-vault >"$role.log" 2>&1 &
    if test "$role" = private; then private_pid=$!; fi
    await_line '^Reserved ' "$role.log"
done

# Both nodes start unknown with reservations. Only the one that can
# receive a dial-back should release its reservation.
for role in public private; do
    for i in $(seq 1 45); do
        fabric status --state "$role" >"$role.json"
        if grep -q "\"nat\": \"$role\"" "$role.json"; then break; fi
        sleep 1
    done
    grep -F "\"nat\": \"$role\"" "$role.json"
done
sleep 2
for role in public private; do
    fabric status --state "$role" | sed -n '/"listening": \[/,/\]/p' >"$role.listeners"
    grep -F '/tcp/' "$role.listeners"
done
if grep -q '/p2p-circuit' public.listeners; then exit 1; fi
grep -F '/p2p-circuit' private.listeners
echo 'AutoNAT: dial-back results and relay reservations passed'

# One public node has both a reachable and an unreachable port.
# The aggregate classification cannot supply either per-address verdict.
verdict() {
    fabric status --state "$1" >"$1.json"
    sed -n "/^  \\\"$2\\\": \\[$/,/^  \\]/p" "$1.json" | grep -Fq "\"/ip4/$addr/tcp/$3\""
}
for i in $(seq 1 25); do
    if verdict public reachable_addrs 4518 && verdict public unreachable_addrs 4520 &&
        verdict private unreachable_addrs 4519; then break; fi
    sleep 1
done
verdict public reachable_addrs 4518
verdict public unreachable_addrs 4520
verdict private unreachable_addrs 4519
echo 'AutoNAT v2: distinct reachable and blocked listeners passed'

# Simulate a scheduler pause while the pin goes away. Require the original
# client to authenticate again and acquire a fresh slot on the new gate.
kill -STOP "$private_pid"
kill -KILL "$gate_pid"
wait "$gate_pid" 2>/dev/null || true
start_gate restart.log
await_line '^Announcing ' restart.log
kill -CONT "$private_pid"
for i in $(seq 1 40); do
    if test "$(grep -c '^Reserved ' private.log)" -ge 2; then break; fi
    sleep 1
done
kill -0 "$private_pid"
test "$(grep -c '^Reserved ' private.log)" -ge 2
grep -F 'Authenticated private ' restart.log
fabric status --state private | grep -F '/p2p-circuit'
echo 'Client recovered its reservation across a pause and gate restart'
trap - EXIT
