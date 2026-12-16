#!/usr/bin/env bash
# Source from the unprivileged preflight or the diskless systemd guest.
# Run only systemd-run as root. The trial executable always runs as the
# existing non-root service account with read-only access to the Go input.
gate_trial() {
    local go=$1 account=$2 input=$3 trial=$4 operator=$5 seconds=$6
    local path unit=fabric-gate-trial rescue=fabric-gate-restore
    local readonly_paths="$input $trial/fabric-rs"
    local -a admin=()
    if (( EUID != 0 )); then
        sudo -v || return 1
        admin=(sudo -n)
    fi
    [[ $go =~ ^[a-z-]+\.service$ && $account =~ ^[a-z][-a-z0-9_]+$ && $account != root ]] || return 1
    [[ $operator =~ ^12D3[a-zA-Z0-9]+$ && $seconds =~ ^[0-9]+$ ]] || return 1
    (( seconds >= 5 && seconds <= 180 )) || return 1
    for path in "$input" "$trial"; do
        [[ $path =~ ^/[-a-zA-Z0-9_./]+$ && $path == "$(realpath "$path")" ]] || return 1
    done
    [[ -x $trial/fabric-rs && -d $trial/store && -S $input/control.sock ]] || return 1
    if [[ -n ${FABRIC_GATE_CONFIG:-} ]]; then
        [[ $FABRIC_GATE_CONFIG =~ ^/[-a-zA-Z0-9_./]+$ && -f $FABRIC_GATE_CONFIG ]] || return 1
        readonly_paths+=" $FABRIC_GATE_CONFIG:$input/config.json"
    fi
    systemctl is-active --quiet "$go" || return 1

    # A second recovery path independent of this shell, SSH and the trial.
    # Start the original service even if the transient process failed to exec.
    "${admin[@]}" systemd-run --unit="$rescue" --on-active="$((seconds+45))s" \
        --timer-property=AccuracySec=1s /usr/bin/systemctl start "$go" || return 1
    systemctl is-active --quiet "$rescue.timer" || return 1
    # Conflicts + ordering serializes the two processes in both directions.
    # No unit files, enablement, polkit rules or installed binaries change.
    "${admin[@]}" systemd-run --unit="$unit" --service-type=exec --collect \
        -p "Conflicts=$go" -p "After=$go" -p "OnFailure=$go" -p "OnSuccess=$go" \
        -p "RuntimeMaxSec=$((seconds+10))s" -p TimeoutStopSec=8s \
        -p "User=$account" -p NoNewPrivileges=yes -p UMask=0077 \
        -p 'AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE' \
        -p 'CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE' \
        -p ProtectSystem=strict -p ProtectHome=tmpfs -p PrivateTmp=yes \
        -p "BindReadOnlyPaths=$readonly_paths" -p "BindPaths=$trial/store" \
        -p ProtectKernelTunables=yes -p ProtectKernelModules=yes -p ProtectKernelLogs=yes \
        -p ProtectControlGroups=yes -p ProtectHostname=yes -p RestrictSUIDSGID=yes \
        -p RestrictRealtime=yes -p RestrictNamespaces=yes -p LockPersonality=yes \
        -p 'RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK' \
        -p SystemCallArchitectures=native \
        "$trial/fabric-rs" mesh --state "$input" --store "$trial/store" \
        --gate-trial "$operator" --seconds "$seconds"
}

# When Go lacks public addresses, give only the Rust process a different
# view of config.json. Keep the real device lock, socket and roster in place.
gate_import() {
    local account=$1 input=$2 binary=$3
    shift 3
    if [[ -z ${FABRIC_GATE_CONFIG:-} ]]; then
        "$binary" import-gate --from "$input" "$@"
        return
    fi
    local -a admin=()
    if (( EUID != 0 )); then admin=(sudo -n); fi
    [[ $FABRIC_GATE_CONFIG =~ ^/[-a-zA-Z0-9_./]+$ && -f $FABRIC_GATE_CONFIG ]] || return 1
    "${admin[@]}" systemd-run --wait --pipe --collect --quiet \
        -p "User=$account" -p NoNewPrivileges=yes -p UMask=0077 \
        -p "BindReadOnlyPaths=$input $FABRIC_GATE_CONFIG:$input/config.json" \
        "$binary" import-gate --from "$input" "$@"
}

# A polkit rule scoped to the existing service may reject a transient unit.
# Only register the new interface, never the link owned by the Go service.
trial_dns() {
    local trial=$1 ip=$2 index
    local -a admin=()
    if (( EUID != 0 )); then admin=(sudo -n); fi
    [[ $ip =~ ^[0-9.]+$ ]] || return 1
    for _ in {1..40}; do
        if [[ -S $trial/store/control.sock && -f /sys/class/net/fabric0/ifindex ]]; then
            read -r index </sys/class/net/fabric0/ifindex
            systemctl is-active --quiet fabric-gate-trial.service || return 1
            ip -4 addr show dev fabric0 | grep -Fq "inet $ip/" || return 1
            if ! resolvectl domain "$index" | grep -Fq '~fabric'; then
                "${admin[@]}" /usr/bin/resolvectl dns "$index" "$ip" || return 1
                "${admin[@]}" /usr/bin/resolvectl domain "$index" '~fabric' || return 1
            fi
            return 0
        fi
        sleep .25
    done
    return 1
}

# Run on the gate as its ordinary service account. This path assumes a
# default-path Go system service and a separate directory per trial.
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    set -euo pipefail
    umask 077
    cd "$(dirname "$0")"
    [[ $EUID != 0 && $# == 3 ]] || exit 2
    [[ $(systemctl show fabric.service -p User --value) == "$(id -un)" ]]
    systemctl is-enabled --quiet fabric.service
    [[ $3 =~ ^[0-9a-f]{64}$ ]]
    echo "$3  fabric-rs" | sha256sum -c -
    ./fabric-rs probe --check --state "$HOME/.config/fabric"
    sudo -v
    python3 gate-check.py "$1" "$2"
    addr=$(ip -4 -o addr show dev fabric0 | awk 'NR==1{split($4,a,"/");print a[1]}')
    [[ -n $addr && ! -e store/mesh.cbor ]]
    gate_trial fabric.service "$(id -un)" "$HOME/.config/fabric" "$PWD" "$2" 90
    trial_dns "$PWD" "$addr" || echo "Check the trial resolver and service logs" >&2
    python3 gate-check.py "$1" "$2" --watch | tee trial.log
fi
