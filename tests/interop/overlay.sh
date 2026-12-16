#!/usr/bin/env bash
# Linux integration lab. Only the disposable containers get TUN capabilities.
set -euo pipefail
cd "$(dirname "$0")/../.."
rust=$PWD
go_src=$(realpath ../fabric)
image=${FABRIC_LAB_IMAGE:-alpine:latest}
lab=$(mktemp -d)
name="fabric-lab-${lab##*.}"
cleanup() {
    if [[ ${success:-0} != 1 ]]; then
        docker logs "$name-leaf" 2>&1 | tail -35 || true
        docker logs "$name-anchor" 2>&1 | tail -20 || true
    fi
    docker rm -f "$name-anchor" "$name-leaf" >/dev/null 2>&1 || true
    docker network rm "$name" >/dev/null 2>&1 || true
    rm -rf "$lab"
}
trap cleanup EXIT
docker image inspect "$image" >/dev/null
cargo build --locked
(
    cd "$go_src"
    go run -mod=readonly "$rust/tests/interop/lab/main.go" "$lab"
    go build -mod=readonly -o "$lab/fabric" ./cmd/fabric
)

# Use the host's matching runtime for both binaries, even on a musl image.
mkdir "$lab/runtime"
chmod -R a+rX "$lab/anchor" "$lab/leaf"
ldd target/debug/fabric-rs "$lab/fabric" |
    awk '$2 == "=>" && $3 ~ /^\// {print $3} $1 ~ /^\// && $1 !~ /:$/ {print $1}' |
    sort -u | xargs -r cp -Lt "$lab/runtime"
loader=$(find "$lab/runtime" -name 'ld-linux*' -printf '%f\n' -quit)
test -n "$loader"

docker network create --internal "$name" >/dev/null
launch() {
    local role=$1
    shift
    docker run --detach --env HOME=/tmp --name "$name-$role" --network "$name" --network-alias "$role" \
        --cap-drop=ALL --cap-add=NET_ADMIN --cap-add=NET_RAW --cap-add=NET_BIND_SERVICE \
        --device=/dev/net/tun --security-opt=no-new-privileges --read-only --tmpfs /tmp \
        -v "$rust:/src/fabric-rs:ro" -v "$go_src:/src/fabric:ro" \
        -v "$lab/runtime:/runtime:ro" -v "$lab/fabric:/fabric:ro" -v "$lab/$role:/fixture:ro" \
        "$image" sh -ec 'umask 077; cp -R /fixture /tmp/state; exec "$@"' -- \
        "/runtime/$loader" --library-path /runtime "$@" >/dev/null
}
case ${1:-go} in
    go) launch anchor /fabric up -state /tmp/state -no-vault -no-astral ;;
    rust) launch anchor /src/fabric-rs/target/debug/fabric-rs mesh --state /tmp/state --store /tmp/store ;;
    *) echo "Usage: $0 [go|rust]" >&2; exit 2 ;;
esac
launch leaf /src/fabric-rs/target/debug/fabric-rs mesh --state /tmp/state --store /tmp/store
for _ in {1..60}; do
    test "$(docker inspect -f "{{.State.Running}}" "$name-leaf")" = true
    test "$(docker inspect -f "{{.State.Running}}" "$name-anchor")" = true
    if docker logs "$name-leaf" 2>&1 | grep 'Authenticated anchor ' >/dev/null; then break; fi
    sleep 0.5
done
docker logs "$name-leaf" 2>&1 | grep -E 'TUN |DNS '
docker logs "$name-leaf" 2>&1 | grep 'Authenticated anchor '
docker exec "$name-leaf" nslookup anchor.fabric 100.99.30.2 | grep -F '100.99.30.1'
docker exec "$name-anchor" nslookup leaf.fabric 100.99.30.1 | grep -F '100.99.30.2'
docker exec "$name-leaf" ping -c 3 -W 2 -s 1372 100.99.30.1
docker exec "$name-anchor" ping -c 3 -W 2 100.99.30.2
# Exercise both TCP stacks with a multi-packet payload that cannot fit in
# the bridge queue. The service is confined to this internal network.
docker exec "$name-anchor" sh -ec 'head -c 1048576 /dev/urandom >/tmp/source'
expected=$(docker exec "$name-anchor" sha256sum /tmp/source | cut -d' ' -f1)
docker exec -d "$name-anchor" sh -ec 'nc -l -s 100.99.30.1 -p 8831 -w 15 </tmp/source'
for _ in {1..40}; do
    if docker exec "$name-anchor" netstat -ntl | grep -q ':8831 '; then break; fi
    sleep 0.1
done
actual=$(timeout 20 docker exec "$name-leaf" sh -ec 'nc -w 12 100.99.30.1 8831 >/tmp/received; sha256sum /tmp/received' | cut -d' ' -f1)
test "$actual" = "$expected"
echo "1 MiB over TCP matched SHA-256 $expected"
success=1
