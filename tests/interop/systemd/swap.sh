# Sourced only by the diskless guest. Go and Rust observers stay up throughout.
# The services take turns on the same TCP port, PeerId and overlay.
[[ ${INVOCATION_ID:-} && $(cat /etc/os-release) == *ID=fabric-lab* ]] || exit 1
pin=/ip4/127.0.0.1/tcp/4567
leaf=/home/fabric/observer
other=/home/fabric/witness
user /fabric-rs config --state "$state" set --listen "$pin" --listed on
# Share only disposable public inputs and a copy of the device key.
mkdir /go-node
cp "$state"/node/{config.json,device.key,cert.cbor} /go-node/
chown -R fabric:fabric /go-node
cat >/etc/systemd/system/go-node.service <<'UNIT'
[Unit]
Description=Disposable Go node
DefaultDependencies=no
[Service]
User=fabric
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
ExecStart=/fabric-go up -state /go-node -no-vault -no-astral
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
TimeoutStopSec=10
UNIT
systemctl daemon-reload
start_go() {
    local report
    systemctl start go-node.service
    for _ in {1..30}; do
        report=$(/fabric-go status -state /go-node 2>/dev/null || true)
        if grep -q 'tun up (fabric0), .fabric dns up' <<<"$report"; then break; fi
        sleep .3
    done
    echo "$report"
    grep -F 'tun up (fabric0), .fabric dns up' <<<"$report"
    grep -F "$pin" <<<"$report"
    go_id=$(awk 'NR==1 {for(i=1;i<NF;i++) if ($i=="peer") print $(i+1)}' <<<"$report")
    [[ $go_id == 12D3* ]]
    # Go reports its listener before resolved finishes registering the link.
    for _ in {1..30}; do
        if resolvectl domain fabric0 | grep -qF '~fabric'; then break; fi
        sleep .2
    done
    resolvectl domain fabric0 | grep -F '~fabric'
    resolvectl query -4 desk.fabric | grep -F 100.64.0.1
}
enroll() {
    local dir=$1 name=$2 did
    did=$(user /fabric-rs device --state "$dir")
    user /fabric-rs circle admit "$did" --state "$state" --passphrase-file /tmp/pass \
        --gate "$pin/p2p/$original" --name "$name" --out "$dir/join"
    user /fabric-rs join --state "$dir" --listen /ip4/127.0.0.1/tcp/0 "$dir/join"
}
check_peers() {
    local agent=$1 events report
    # Read only events since the previous daemon released fabric0.
    for _ in {1..100}; do
        events=$(sed -n "${first},\$p" /tmp/observer.log)
        if grep -q "^Authenticated desk $original via direct" <<<"$events" &&
            grep -q "^Sync $original via direct" <<<"$events"; then break; fi
        sleep .25
    done
    grep "^Authenticated desk $original via direct" <<<"$events"
    grep "^Sync $original via direct" <<<"$events"

    # The uninterrupted Go process must identify each implementation.
    for _ in {1..70}; do
        report=$(user /fabric-go status -state "$other/node" 2>/dev/null || true)
        if grep -Eq "desk +connected +member +.*$original +$agent" <<<"$report"; then break; fi
        sleep .5
    done
    grep -E "desk +connected +member +.*$original +$agent" <<<"$report"
    if [[ $agent == fabric-rs/ ]]; then
        for _ in {1..50}; do
            report=$(user /fabric-rs status --state "$state")
            if [[ $(grep -c '"sync": true' <<<"$report") -ge 2 ]] &&
                grep -qF '"agent": "fabric/' <<<"$report" &&
                grep -qF '"agent": "fabric-rs/' <<<"$report"; then break; fi
            sleep .3
        done
        [[ $(grep -c '"sync": true' <<<"$report") -ge 2 ]]
        grep -F '"agent": "fabric/' <<<"$report"
        grep -F '"agent": "fabric-rs/' <<<"$report"
    else
        report=$(/fabric-go status -state /go-node)
        grep -E 'observer +connected +member' <<<"$report"
        grep -E 'witness +connected +member' <<<"$report"
    fi
    resolvectl query -4 observer.fabric | grep -F 100.64.0.2
    resolvectl query -4 witness.fabric | grep -F 100.64.0.3
}
stop_node() {
    systemctl stop "$1"
    first=$(($(sed -n '$=' /tmp/observer.log) + 1))
    [[ ! -d /sys/class/net/fabric0 ]]
    if resolvectl domain | grep -F '~fabric'; then exit 1; fi
}
start_go
original=$go_id
enroll "$leaf" observer
enroll "$other" witness
user /fabric-go up -state "$other/node" -no-vault -no-astral -no-tun &
witness_pid=$!
first=1
user /fabric-rs up --state "$leaf" --no-tun --no-vault >/tmp/observer.log 2>&1 &
observer_pid=$!
check_peers fabric/
stop_node go-node.service
sha256sum /go-node/{config.json,device.key,cert.cbor} >/go-state
install_unit
check_node true
[[ $original == "$local_id" ]]
check_peers fabric-rs/
stop_node "$service"
sha256sum -c /go-state
start_go
[[ $original == "$go_id" ]]
check_peers fabric/
kill -0 "$observer_pid" "$witness_pid"
source /trial.sh
stop_node go-node.service
echo "Restored Go after Rust served the overlay for $original"

# Reuse the trial's verified membership in a fresh single-circle workspace.
state=/home/fabric/imported
import_gate() {
    gate_import fabric /go-node /fabric-rs --trial-store "$trial/store" \
        --state "$state" --peer "$original" --queue-admin "$operator" "$@"
}
sha256sum /go-node/{config.json,device.key,cert.cbor} "$trial/store/mesh.cbor" >/go-state
import_gate --check
[[ ! -e $state ]]
import_gate
if import_gate; then exit 1; fi
# Exercise the package path on the imported gate with both witnesses live.
cp /fabric-rs /usr/bin/fabric-rs
/bin/bash /install --system --package -u fabric -s "$state"
pid=$(systemctl show -p MainPID --value "$service")
[[ /proc/$pid/exe -ef /usr/bin/fabric-rs ]]
for attempt in initial restart; do
    check_peers fabric-rs/
    report=$(user /fabric-rs status --state "$state")
    for key in relay listed queue_host dns overlay vault; do grep -q "\"$key\": true" <<<"$report"; done
    grep -q "\"local\": \"$original\"" <<<"$report"
    [[ -S $state/store/vault/control.sock && -S $state/store/astral/control.sock ]]
    resolvectl domain fabric0 | grep -F '~fabric'
    stop_node "$service"
    if [[ $attempt == initial ]]; then systemctl start "$service"; fi
done
sha256sum -c /go-state
start_go
[[ $original == "$go_id" ]]
check_peers fabric/
stop_node go-node.service
echo "Verified imported gate, Rust restart and Go rollback"
echo FABRIC_SERVICE_OK
