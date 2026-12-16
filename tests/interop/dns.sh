#!/usr/bin/env bash
# Publish a DNS zone and enroll over loopback inside one isolated namespace.
set -euo pipefail
cd "$(dirname "$0")/../.."
rust=$PWD
image=${FABRIC_LAB_IMAGE:-alpine:latest}
lab=$(mktemp -d)
name="fabric-dns-${lab##*.}"
cleanup() {
    docker rm -f "$name" >/dev/null 2>&1 || true
    rm -rf "$lab"
}
trap cleanup EXIT
docker image inspect "$image" >/dev/null
cargo build --locked
(cd ../fabric && CGO_ENABLED=0 go build -mod=readonly -o "$lab/zone" "$rust/tests/interop/dns/main.go")
mkdir "$lab/runtime"
ldd target/debug/fabric-rs |
    awk '$2 == "=>" && $3 ~ /^\// {print $3} $1 ~ /^\// {print $1}' |
    sort -u | xargs -r cp -Lt "$lab/runtime"
loader=$(find "$lab/runtime" -name 'ld-linux*' -printf '%f\n' -quit)
test -n "$loader"
printf 'nameserver 127.0.0.1\noptions attempts:1 timeout:1\n' >"$lab/resolv.conf"
case ${1:-} in
    "") limit=60 ;;
    rotate) limit=360 ;;
    *) echo "Usage: $0 [rotate]" >&2; exit 2 ;;
esac
timeout "$limit" docker run --rm --name "$name" --network none --read-only --tmpfs /tmp \
    --cap-drop ALL --cap-add NET_BIND_SERVICE --security-opt no-new-privileges \
    -e ROTATE="${1:-}" -e HOME=/tmp -e LOADER="$loader" -v "$lab/runtime:/runtime:ro" -v "$lab/zone:/zone:ro" -v "$lab/resolv.conf:/etc/resolv.conf:ro" \
    -v "$rust/target/debug/fabric-rs:/fabric-rs:ro" \
    -v "$rust/tests/interop/dns/enroll.sh:/enroll.sh:ro" "$image" sh /enroll.sh
