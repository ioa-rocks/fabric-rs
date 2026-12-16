#!/bin/sh
# Only run via ../dns.sh in the disposable container.
set -eu
umask 077
cd /tmp
trap 'for log in *.log; do test ! -f "$log" || tail -20 "$log"; done' EXIT
fabric() {
    /runtime/"$LOADER" --library-path /runtime /fabric-rs "$@"
}
await_line() {
    for i in $(seq 1 120); do
        if grep -q "$1" "$2"; then return; fi
        sleep 0.1
    done
    echo "Timed out waiting for $1 in $2" >&2
    exit 1
}
echo disposable >pass
fabric circle init --name lab --device gate --state gate --passphrase-file pass \
    --listen /ip4/0.0.0.0/tcp/4517 --listen /ip4/0.0.0.0/udp/4517/quic-v1
circle=$(fabric circle list --state gate | awk '$1=="Circle" {print $3}')
test -n "$circle"
fabric announce-txt --state gate gate.test >gate.zone
/zone >zone.log 2>&1 &
fabric config --state gate set --announce gate.test --queue local --tun off --relay on
fabric up --state gate >gate.log 2>&1 &
await_line 'Listening ' gate.log
fabric request --state leaf --name leaf --circle "$circle" --gate gate.test \
    --listen /ip4/127.0.0.1/tcp/0 --seconds 20 >request.log 2>&1 &
request=$!
await_line 'Join request ' gate.log
fp=$(awk '/Verify fingerprint/ {print $3}' request.log)
test -n "$fp"
fabric queue --state gate list | grep -F "$fp leaf"
fabric queue --state gate approve "$fp" --passphrase-file pass
wait "$request"
fabric config --state leaf show | grep -F '/dns4/gate.test/'
fabric up --state leaf --no-tun >leaf.log 2>&1 &
await_line 'Authenticated gate ' leaf.log
await_line 'Sync ' leaf.log
fabric status --state gate | sed -n '/"announced": \[/,/\]/p' >addresses
for base in /dns4/gate.test /ip4/127.0.0.1; do
    grep -F "$base/tcp/4517" addresses
    grep -F "$base/udp/4517/quic-v1" addresses
done
fabric graph --state leaf | grep -F '(this node)'
echo "Published TXT, matched circle and fingerprint, approved and reconnected by name"

if test "$ROTATE" = rotate; then
    touch rotate
    for i in $(seq 1 66); do
        sleep 5
        fabric status --state gate | sed -n '/"announced": \[/,/\]/p' >addresses
        if grep -qF '/ip4/127.0.0.2/tcp/4517' addresses; then break; fi
    done
    grep -F '/ip4/127.0.0.2/tcp/4517' addresses
    grep -F '/ip4/127.0.0.2/udp/4517/quic-v1' addresses
    if grep -qF '/ip4/127.0.0.1/' addresses; then exit 1; fi
    echo "Automatic refresh replaced both IP announcements"
fi
trap - EXIT
