# Run only as lab.service in the disposable initramfs.
set -euo pipefail
[[ ${INVOCATION_ID:-} && $(cat /etc/os-release) == *ID=fabric-lab* ]] || exit 1
trap 'echo "Guest exit $?"; reboot -f' EXIT
export PATH=/usr/bin:/usr/sbin SYSTEMD_COLORS=0
# This guest has no udev. Supply the usual TUN device permissions.
chmod 0666 /dev/net/tun
mkdir /home/fabric
chown fabric:fabric /home/fabric
mkdir -p /run/dbus /run/systemd/resolve
chown systemd-resolve:systemd-resolve /run/systemd/resolve
systemctl start dbus.service
/fabric-rs dns setup --user fabric
if [[ -f /swap ]]; then
    # The synthetic Go gate runs under its own non-root unit in this VM.
    rules=/etc/polkit-1/rules.d
    sed 's/fabric-rs.service/go-node.service/' "$rules/50-fabric-rs-dns.rules" >"$rules/51-test-go.rules"
fi
runuser -u polkitd -- /usr/lib/polkit-1/polkitd &
runuser -u systemd-resolve -- /usr/lib/systemd/systemd-resolved &
for _ in {1..40}; do
    if resolvectl dns 2>/dev/null; then break; fi
    sleep .1
done
state=/home/fabric/device
user() { runuser -u fabric -- "$@"; }
echo disposable >/tmp/pass
user /fabric-rs circle init --state "$state" --passphrase-file /tmp/pass \
    --name lab --device desk --listen /ip4/127.0.0.1/tcp/0
user /fabric-rs circle init --state "$state" --in-circle team --passphrase-file /tmp/pass \
    --name team --device backend --listen /ip4/127.0.0.1/tcp/0
user /fabric-rs config set --state "$state" --in-circle team --tun on \
    --network 100.64.0.0/24 --dns-suffix labnet --vault-default deny --astral off
user touch /home/fabric/private
service=fabric-rs.service
build=/previous
cp /fabric-rs "$build"
echo old-build >>"$build"
install_unit() { /bin/bash /install --system -u fabric -b "$build" -s "$state" "$@"; }
check_node() {
    local overlay=$1 pid report all
    for _ in {1..20}; do
        if report=$(user /fabric-rs status --state "$state" 2>/dev/null); then break; fi
        sleep .25
    done
    grep -F "\"overlay\": $overlay" <<<"$report"
    grep -F "\"dns\": $overlay" <<<"$report"
    grep -F '"vault": true' <<<"$report"
    local_id=$(sed -n 's/^  "local": "\([^"]*\)".*/\1/p' <<<"$report")
    [[ -n $local_id ]]
    all=$(user /fabric-rs status --state "$state" --all)
    [[ $(grep -c '"state": "running"' <<<"$all") == 2 ]]
    pid=$(systemctl show -p MainPID --value "$service")
    [[ $pid -gt 1 ]]
    grep -E '^Uid:[[:space:]]+1000[[:space:]]+1000' "/proc/$pid/status"
    grep -E '^NoNewPrivs:[[:space:]]+1' "/proc/$pid/status"
    if [[ $overlay == true ]]; then
        grep -E '^CapEff:[[:space:]]+0+1400$' "/proc/$pid/status"
        ip addr show fabric0 | grep '100.64.0.1/'
        for _ in {1..30}; do
            if resolvectl dns fabric0 | grep -F '100.64.0.1' &&
                resolvectl dns fabric1 | grep -F '100.64.1.1'; then break; fi
            sleep .2
        done
        resolvectl domain fabric0 | grep -F '~fabric'
        resolvectl dns fabric0 | grep -F 100.64.0.1
        resolvectl query -4 desk.fabric | grep -F 100.64.0.1
        grep -F '"local_ip": "100.64.1.1/24"' <<<"$all"
        [[ $(grep -c '"ip": "100.64.0.1/24"' <<<"$all") == 2 ]]
        ip addr show fabric1 | grep '100.64.1.1/'
        resolvectl domain fabric1 | grep -F '~labnet'
        resolvectl dns fabric1 | grep -F 100.64.1.1
        resolvectl query -4 backend.labnet | grep -F 100.64.1.1
        if resolvectl query -4 backend.fabric || resolvectl query -4 desk.labnet; then exit 1; fi
        [[ ! -S $state/circles/team/store/astral/control.sock ]]
        # Same account outside fabric-rs.service cannot change the route.
        if user resolvectl --no-ask-password domain fabric0 '~wrong' 2>/tmp/denied; then exit 1; fi
        grep -Ei 'access denied|authentication' /tmp/denied
        resolvectl domain fabric0 | grep -F '~fabric'
    else
        grep -E '^CapEff:[[:space:]]+0+$' "/proc/$pid/status"
        [[ ! -d /sys/class/net/fabric0 && ! -d /sys/class/net/fabric1 ]]
        if resolvectl domain | grep -F '~labnet'; then exit 1; fi
        if resolvectl domain | grep -F '~fabric'; then exit 1; fi
        if resolvectl dns | grep -E '100\.64\.[01]\.1'; then exit 1; fi
    fi
    # Exercise the daemon's actual mount namespace as the service UID.
    nsenter -t "$pid" -m -r -S 1000 -G 1000 /bin/bash -ec '
        [[ $(id -u) == 1000 && ! -e /home/fabric/private && ! -e /tmp/pass ]]
        for dir in "$1" "$1/circles/team"; do
            [[ -r "$dir/node/config.json" ]]
            if touch "$dir/node/forbidden" 2>/dev/null; then exit 1; fi
            touch "$dir/store/writable"
        done
    ' -- "$state"
    for dir in "$state" "$state/circles/team"; do
        [[ -f "$dir/store/writable" && ! -f "$dir/node/forbidden" ]]
        rm "$dir/store/writable"
    done
    echo "Verified PID $pid and sandbox for $local_id"
}
if [[ -f /swap ]]; then
    source /swap
    exit 0
fi
install_unit
systemctl is-enabled "$service"
check_node true
original=$local_id
rm /previous
mkdir -p /run/sshd
/usr/sbin/sshd -e
/fabric-rs deploy --system --check 127.0.0.1

# Reject only the replacement. A successful rollback must start the
# original inode under the very same manager and sandbox policy.
ln /usr/local/bin/fabric-rs /original
mkdir /etc/systemd/system/fabric-rs.service.d
dropin=/etc/systemd/system/fabric-rs.service.d/reject-new.conf
cat >"$dropin" <<'UNIT'
[Service]
ExecStartPre=/bin/bash -ec '[[ /original -ef /usr/local/bin/fabric-rs ]]'
UNIT
systemctl daemon-reload
if /fabric-rs deploy --system 127.0.0.1 >/tmp/rollback.log 2>&1; then exit 1; fi
cat /tmp/rollback.log
grep -q 'Restoring previous executable' /tmp/rollback.log
grep -q "Healthy $original " /tmp/rollback.log
[[ /original -ef /usr/local/bin/fabric-rs ]]
check_node true
[[ $original == "$local_id" ]]
rm "$dropin" /original
systemctl daemon-reload
/fabric-rs deploy --system --check 127.0.0.1
/fabric-rs deploy --system 127.0.0.1
cmp /fabric-rs /usr/local/bin/fabric-rs
/fabric-rs deploy --system --check 127.0.0.1
check_node true
[[ $original == "$local_id" ]]
# Two Rust nodes sharing one test kernel. Give the second node a distinct
# interface slot. Both nodes use the default signed /24 for the team.
other=/tmp/other
/fabric-rs circle init --state "$other" --passphrase-file /tmp/pass \
    --name other --device other --subnet '' --listen /ip4/127.0.0.1/tcp/0
did=$(/fabric-rs device --state "$other")
team=$(user /fabric-rs status --state "$state" --in-circle team)
listen=$(sed -n 's/^    "\(\/ip4\/127\.0\.0\.1\/tcp\/[0-9]*\)".*/\1/p' <<<"$team")
[[ -n $listen ]]
user /fabric-rs circle admit "$did" --state "$state" --in-circle team --passphrase-file /tmp/pass \
    --gate "$listen/p2p/$local_id" --name guest --ip 100.64.0.3 --out /home/fabric/guest
/fabric-rs join --state "$other" --in-circle team --listen /ip4/127.0.0.1/tcp/0 /home/fabric/guest
/fabric-rs config set --state "$other" --in-circle team --tun on --network 100.64.0.0/24
sed -i 's/"tun_slot": 1/"tun_slot": 2/' "$other/circles/team/node/config.json"
/fabric-rs up --state "$other" --no-vault --no-dns >/tmp/other.log &
child=$!
for _ in {1..60}; do
    if grep -q "^Sync $local_id via direct" /tmp/other.log; then break; fi
    sleep .25
done
cat /tmp/other.log
grep "^Sync $local_id via direct" /tmp/other.log
ip addr show fabric2 | grep 100.64.2.3/
resolvectl query -4 guest.labnet | grep -F 100.64.1.3
# First TUN streams open lazily in both directions under software emulation.
busybox ping -c 3 -W 10 -s 1372 100.64.1.3
busybox ping -c 3 -W 10 100.64.2.1
head -c 65536 /dev/urandom >/tmp/source
printf '#!/bin/sh\nexec cat /tmp/source\n' >/tmp/send
chmod +x /tmp/send
timeout 25 busybox nc -l -p 8831 -e /tmp/send &
listener=$!
sleep .5
timeout 20 /bin/bash -ec 'cat </dev/tcp/100.64.1.3/8831 >/tmp/received'
wait "$listener"
cmp /tmp/source /tmp/received
echo 'Translated TCP transfer matched'
kill -TERM "$child"
wait "$child"

# Restart without system DNS configuration and require a numeric peer.
rm /etc/resolv.conf
build=/fabric-rs
install_unit --no-tun
check_node false
[[ $original == "$local_id" ]]
leaf=/home/fabric/leaf
did=$(user /fabric-rs device --state "$leaf")
listen=$(user /fabric-rs status --state "$state" | sed -n 's/^    "\(\/ip4\/127\.0\.0\.1\/tcp\/[0-9]*\)".*/\1/p')
[[ -n $listen ]]
user /fabric-rs circle admit "$did" --state "$state" --passphrase-file /tmp/pass \
    --gate "$listen/p2p/$local_id" --name laptop --out /home/fabric/join
user /fabric-rs join --state "$leaf" --listen /ip4/127.0.0.1/tcp/0 /home/fabric/join
user /bin/bash -ec '
    /fabric-rs up --state "$1" --no-tun --no-vault >/tmp/leaf.log &
    child=$!
    for _ in {1..60}; do
        if grep -q "^Sync $2 via direct" /tmp/leaf.log; then break; fi
        sleep .25
    done
    kill -TERM "$child"
    wait "$child"
    grep "^Authenticated desk $2 via direct" /tmp/leaf.log
    grep "^Sync $2 via direct" /tmp/leaf.log
' -- "$leaf" "$local_id"
systemctl disable --now "$service"
[[ ! -S "$state/store/control.sock" && ! -S "$state/circles/team/store/control.sock" ]]
echo FABRIC_SERVICE_OK
