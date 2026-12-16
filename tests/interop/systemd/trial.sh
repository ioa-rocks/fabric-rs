# Sourced inside the swap guest only. Use its Go service and witnesses.
[[ ${INVOCATION_ID:-} && $(cat /etc/os-release) == *ID=fabric-lab* ]] || exit 1
source /gate-trial.sh
trial=/home/fabric/test
mkdir -p "$trial/store"
chmod 700 "$trial/store"
chown -R fabric:fabric "$trial"
cp /fabric-rs "$trial/fabric-rs"
operator=$(user /fabric-rs circle list --state "$state" | awk '$1=="observer" {print $3}')
[[ $operator == 12D3* ]]
wait_go() {
    for _ in {1..100}; do
        if systemctl is-active --quiet go-node.service && [[ -S /go-node/control.sock ]]; then
            return
        fi
        sleep .25
    done
    return 1
}
# The input isn't a queue host yet. Startup must fail and restore Go.
gate_trial go-node.service fabric /go-node "$trial" "$operator" 8
sleep .6
wait_go
start_go
systemctl is-active --quiet fabric-gate-restore.timer
systemctl stop fabric-gate-restore.timer
echo "Restored Go after failed gate startup"
user /fabric-rs config --state "$state" set --queue local
stop_node go-node.service
cp "$state/node/config.json" /go-node/
chown fabric:fabric /go-node/config.json
user /fabric-rs config --state "$state" set --announce "$pin"
export FABRIC_GATE_CONFIG="$state/node/config.json"
sha256sum /go-node/config.json >/go-config
start_go
gate_trial go-node.service fabric /go-node "$trial" "$operator" 12
for _ in {1..50}; do
    if [[ -S $trial/store/control.sock ]]; then break; fi
    sleep .2
done
trial_dns "$trial" 100.64.0.1
resolvectl domain fabric0 | grep -F "~fabric"
resolvectl query -4 desk.fabric | grep -F 100.64.0.1
report=$(user /fabric-rs status --state "$trial")
for key in relay listed queue_host dns overlay; do grep -q "\"$key\": true" <<<"$report"; done
grep -q "\"local\": \"$original\"" <<<"$report"
wait_go
start_go
systemctl stop fabric-gate-restore.timer
[[ $original == "$go_id" ]]
echo "Restored Go after bounded gate trial"
sha256sum -c /go-config
