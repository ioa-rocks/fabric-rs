#!/usr/bin/env bash
# Two private networks behind distinct Linux NATs. No container has an
# outside route. All packet-filter and route changes run inside containers.
set -euo pipefail
cd "$(dirname "$0")/../.."
image=${FABRIC_LAB_IMAGE:-alpine:latest}
lab=$(mktemp -d)
name="fabric-nat-${lab##*.}"
bin=$PWD/target/debug/fabric-rs
cleanup() {
    for role in west east gate west-router east-router probes; do
        if [[ ${success:-0} != 1 ]]; then
            docker logs "$name-$role" 2>/dev/null | tail -18 || true
        fi
        if [[ $role == *-router && ${success:-0} != 1 ]]; then
            docker exec "$name-$role" /runtime/start /runtime/nft list table ip lab || true
        fi
        docker rm -f "$name-$role" >/dev/null 2>&1 || true
    done
    for net in west east public; do
        docker network rm "$name-$net" >/dev/null 2>&1 || true
    done
    rm -rf "$lab"
}
trap cleanup EXIT
docker image inspect "$image" >/dev/null
cargo build --locked
mkdir "$lab/runtime"
cp -L "$(command -v nft)" "$lab/runtime/nft"
ldd "$bin" "$lab/runtime/nft" |
    awk '$2 == "=>" && $3 ~ /^\// {print $3} $1 ~ /^\// && $1 !~ /:$/ {print $1}' |
    sort -u | xargs -r cp -Lt "$lab/runtime"
loader=$(find "$lab/runtime" -name 'ld-linux*' -printf '%f\n' -quit)
test -n "$loader"
cat >"$lab/runtime/start" <<EOF
#!/bin/sh
exec /runtime/$loader --library-path /runtime "\$@"
EOF
chmod 755 "$lab/runtime/start"
for net in west east public; do
    docker network create --internal "$name-$net" >/dev/null
done
common=(--read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges
    -v "$lab/runtime:/runtime:ro")
timeout 120 docker run --rm --name "$name-probes" --network none "${common[@]}" \
    --cap-add NET_ADMIN -v "$bin:/fabric-rs:ro" \
    -v "$PWD/tests/interop/nat/probes.sh:/probes.sh:ro" "$image" sh /probes.sh

wan=$(docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' "$name-public")
address() {
    docker inspect -f "{{(index .NetworkSettings.Networks \"$name-$2\").IPAddress}}" "$name-$1"
}
for side in west east; do
    router="$name-$side-router"
    docker run -d --name "$router" --network "$name-$side" "${common[@]}" \
        --cap-add NET_ADMIN --sysctl net.ipv4.ip_forward=1 "$image" sleep 240 >/dev/null
    docker network connect "$name-public" "$router"
    public=$(address "$side-router" public)
    iface=$(docker exec "$router" ip -o -4 addr | awk -v ip="$public/" 'index($4,ip)==1 {print $2}')
    [[ $iface =~ ^eth[0-9]+$ ]]
    # Silently drop unsolicited UDP. Delivering it to the router itself
    # would create a competing conntrack entry before the second dial.
    docker exec -i "$router" /runtime/start /runtime/nft -f - <<EOF
table ip lab {
    chain input {
        type filter hook input priority filter;
        iifname "$iface" udp dport 4517 drop
    }
    chain forward {
        type filter hook forward priority filter; policy drop;
        oifname "$iface" ip daddr $wan counter accept
        iifname "$iface" ct state established,related accept
    }
    chain postrouting {
        type nat hook postrouting priority srcnat;
        oifname "$iface" masquerade
    }
}
EOF
    echo "$side NAT: $(address "$side-router" "$side") -> $public"
done

launch() {
    local role=$1 net=$2
    chmod -R a+rX "$lab/$role"
    docker run -d --name "$name-$role" --network "$name-$net" "${common[@]}" \
        --cap-add NET_ADMIN -v "$lab/$role:/fixture:ro" -v "$bin:/fabric-rs:ro" \
        "$image" sh -ec '
        umask 077
        cp -R /fixture /tmp/node
        while [ ! -f /tmp/start ]; do sleep .1; done
        set -- --no-dns
        if [ -f /tmp/gate ]; then
            set -- --relay --listed --announce "$(cat /tmp/gate)"
        fi
        exec /runtime/start /fabric-rs up --state /tmp/node --no-tun --no-vault "$@"
    ' >/dev/null
}
await_log() {
    for i in {1..100}; do
        if docker logs "$name-$1" 2>&1 | grep -E "$2" >"$lab/match"; then
            head -n 1 "$lab/match"
            return
        fi
        sleep .2
    done
    echo "No $2 on $1" >&2
    exit 1
}

listen=/ip4/0.0.0.0/udp/4517/quic-v1
echo disposable >"$lab/pass"
owner() { "$bin" circle --state "$lab/gate" --passphrase-file "$lab/pass" "$@"; }
owner init --name lab --device gate --listen "$listen"
launch gate public
gate="/ip4/$(address gate public)/udp/4517/quic-v1"
docker exec "$name-gate" sh -c 'echo "$1" >/tmp/gate; touch /tmp/start' -- "$gate"
await_log gate '^Announcing '
pin=$(awk '{print $2}' "$lab/match")
for side in west east; do
    id=$("$bin" device --state "$lab/$side")
    owner admit "$id" --name "$side" --gate "$pin" --out "$lab/$side.bundle"
    "$bin" join --state "$lab/$side" --listen "$listen" "$lab/$side.bundle"
    launch "$side" "$side"
    docker exec "$name-$side" ip route add default via "$(address "$side-router" "$side")"
    docker exec "$name-$side" touch /tmp/start
    await_log "$side" '^Reserved '
done
await_log gate 'CircuitReqAccepted'
for side in west east; do
    other=west
    if [[ $side == west ]]; then other=east; fi
    await_log "$side" "Authenticated $other .* via direct"
    # Simultaneous dials can yield two verified direct connections.
    # A sync can run on either, whereas the ping must cover the DCUtR link.
    check='.members[] | select(.name==$other) | .links |
        select(any(.dcutr and .ping) and any(.sync) and all(.path=="direct" and .transport=="quic"))'
    for i in {1..40}; do
        docker exec "$name-$side" /runtime/start /fabric-rs status --state /tmp/node >"$lab/$side.status"
        if jq -e --arg other "$other" "$check" "$lab/$side.status" >/dev/null; then
            break
        fi
        sleep .2
    done
    jq -e --arg other "$other" "$check" "$lab/$side.status"
done
echo 'Two NATs: coordinated QUIC upgrade, membership, ping, sync and circuit retirement passed'
source tests/interop/nat/roam.sh
success=1
