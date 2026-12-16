#!/usr/bin/env bash
# An isolated system bus and systemd-resolved. Never use the host bus, DNS
# settings, service manager, interfaces or namespace.
set -euo pipefail
cd "$(dirname "$0")/../.."
image=${FABRIC_LAB_IMAGE:-alpine:latest}
lab=$(mktemp -d)
name="fabric-resolver-${lab##*.}"
cleanup() {
    if [[ ${success:-0} != 1 ]]; then
        docker logs "$name" 2>&1 | tail -15 || true
        docker exec "$name" sh -c 'tail -20 /tmp/*.log' || true
    fi
    docker rm -f "$name" >/dev/null 2>&1 || true
    rm -rf "$lab"
}
trap cleanup EXIT
docker image inspect "$image" >/dev/null
cargo build --locked
mkdir "$lab/runtime"
bins=(/usr/lib/systemd/systemd-resolved /usr/bin/dbus-daemon /usr/bin/resolvectl)
cp -L "${bins[@]}" "$lab/runtime"
ldd target/debug/fabric-rs "${bins[@]}" |
    awk '$2 == "=>" && $3 ~ /^\// {print $3} $1 ~ /^\// && $1 !~ /:$/ {print $1}' |
    sort -u | xargs -r cp -Lt "$lab/runtime"
loader=$(find "$lab/runtime" -name 'ld-linux*' -printf '%f\n' -quit)
test -n "$loader"
cat >"$lab/runtime/start" <<EOF
#!/bin/sh
exec /runtime/$loader --library-path /runtime "\$@"
EOF
cat >"$lab/resolvectl" <<'EOF'
#!/bin/sh
exec /runtime/start /runtime/resolvectl "$@"
EOF
chmod 755 "$lab/runtime/start" "$lab/resolvectl"
cat >"$lab/runtime/bus.conf" <<'EOF'
<busconfig>
  <type>system</type>
  <listen>unix:path=/run/dbus/system_bus_socket</listen>
  <policy context="default">
    <allow user="*"/>
    <allow own="*"/>
    <allow send_destination="*"/>
    <allow receive_sender="*"/>
  </policy>
</busconfig>
EOF
printf 'root:x:0:0:root:/tmp:/bin/sh\nsystemd-resolve:x:300:300:Resolver:/tmp:/bin/false\n' >"$lab/passwd"
printf 'a63c65829a414d4a87e08437a2850c29\n' >"$lab/machine-id"
printf 'nameserver 127.0.0.53\n' >"$lab/resolv.conf"
docker run -d --name "$name" --network none --read-only --tmpfs /tmp --tmpfs /run \
    --security-opt no-new-privileges --cap-drop ALL --cap-add NET_ADMIN --cap-add NET_BIND_SERVICE \
    --device=/dev/net/tun -v "$lab/runtime:/runtime:ro" -v "$lab/resolvectl:/usr/bin/resolvectl:ro" \
    -v "$lab/resolv.conf:/etc/resolv.conf:ro" -v "$lab/machine-id:/etc/machine-id:ro" -v "$lab/passwd:/etc/passwd:ro" \
    -v "$PWD/target/debug/fabric-rs:/fabric-rs:ro" -e HOME=/tmp "$image" sh -ec '
    mkdir -p /run/dbus /run/systemd/resolve
    chmod 777 /run/systemd/resolve
    exec /runtime/start /runtime/dbus-daemon --nofork --config-file=/runtime/bus.conf
' >/dev/null
inside() { timeout 20 docker exec "$name" "$@"; }
inside sh -ec 'for i in $(seq 1 50); do test ! -S /run/dbus/system_bus_socket || exit 0; sleep .1; done; exit 1'
docker exec --user 300:300 -d "$name" sh -c 'exec /runtime/start /runtime/systemd-resolved >/tmp/resolver.log 2>&1'
inside sh -ec 'for i in $(seq 1 50); do if resolvectl dns 2>/dev/null; then exit 0; fi; sleep .1; done; exit 1'
inside sh -ec '
    umask 077
    echo disposable >/tmp/pass
    /runtime/start /fabric-rs circle init --state /tmp/node --name lab --device desk \
        --listen /ip4/127.0.0.1/tcp/0 --passphrase-file /tmp/pass
'
docker exec -d "$name" sh -c 'echo $$ >/tmp/node.pid; exec /runtime/start /fabric-rs up --state /tmp/node >/tmp/node.log 2>&1'
inside sh -ec 'for i in $(seq 1 80); do grep -q "Registered ~fabric" /tmp/node.log && exit 0; sleep .1; done; exit 1'
inside /runtime/start /fabric-rs status --state /tmp/node | grep -F '"dns": true'
inside resolvectl dns fabric0 | grep -F 100.64.0.1
inside resolvectl domain fabric0 | grep -F '~fabric'
inside resolvectl query -4 desk.fabric | grep -F 100.64.0.1
inside sh -ec 'kill -TERM "$(cat /tmp/node.pid)"
    for i in $(seq 1 50); do
        routes=$(resolvectl domain)
        servers=$(resolvectl dns)
        if test ! -e /sys/class/net/fabric0 &&
            ! echo "$routes" | grep -q "~fabric" &&
            ! echo "$servers" | grep -qF "100.64.0.1"; then exit 0; fi
        sleep .1
    done
    exit 1'
echo 'Resolver registration, routed lookup and interface cleanup passed'
success=1
