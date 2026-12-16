# Sourced by nat.sh after the initial QUIC upgrade. Keep the client and
# both routers alive. A new admission during the outage gives us fresh
# signed evidence of sync, even if QUIC migrates a connection in place.
roam() {
    local from=$1 to=$2 old new local_id marker key read_status i
    local status="$lab/west.status"
    local_id=$(jq -er .local "$status")
    old=$(address west "$from")
    marker="offline-$to"
    key=$("$bin" device --state "$lab/$marker")
    docker network disconnect "$name-$from" "$name-west"
    docker exec "$name-west" sh -ec 'test "$(ls /sys/class/net)" = lo'
    docker exec "$name-gate" sh -ec '
        umask 077
        echo disposable >/tmp/pass
        /runtime/start /fabric-rs circle --state /tmp/node --passphrase-file /tmp/pass \
            admit "$1" --no-overlay --name "$2" --out "/tmp/$2.bundle"
    ' -- "$key" "$marker"
    await_log gate "^Member $marker "
    docker network connect "$name-$to" "$name-west"
    docker exec "$name-west" ip route add default via "$(address "$to-router" "$to")"
    new=$(address west "$to")
    [[ -n $new && $new != "$old" ]]
    echo "Moved west from $old to $new"
    read_status='.local == $id and
        any(.listening[]; startswith("/ip4/"+$new+"/udp/")) and
        all(.listening[]; startswith("/ip4/"+$old+"/") | not) and
        any(.members[]; .name == $marker and .did == $key) and
        any(.members[]; .name == "gate" and .reserved and
            any(.links[]; .path == "direct" and .ping and .sync))'
    for i in {1..90}; do
        docker exec "$name-west" /runtime/start /fabric-rs status --state /tmp/node >"$status"
        if jq -e --arg id "$local_id" --arg new "$new" --arg old "$old" \
            --arg marker "$marker" --arg key "$key" "$read_status" "$status" >/dev/null; then
            echo "Recovered gate ping, reservation and signed roster after moving to $to"
            return
        fi
        sleep .5
    done
    cat "$status" >&2
    return 1
}

roam west east
roam east west
