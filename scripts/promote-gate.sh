#!/usr/bin/env bash
# First install only. Run from a private staging directory on the gate as
# the Go service user. Both the Go input and trial snapshot stay in place.
set -euo pipefail
umask 077
cd "$(dirname "$0")"
source ./gate-trial.sh
if [[ $EUID == 0 || $# -lt 4 ]]; then
    echo "Usage: $0 PEER OPERATOR SHA256 TRIAL_STORE [--package] [--check]" >&2
    exit 2
fi
peer=$1 operator=$2 digest=$3 trial=$4
account=$(id -un)
input=$HOME/.config/fabric
state=$HOME/.local/share/fabric-rs
local_binary=/usr/local/bin/fabric-rs
binary=$local_binary
install_options=(-b "$binary")
check=0
for option in "${@:5}"; do
    case "$option" in
        --package) binary=/usr/bin/fabric-rs; install_options=(--package) ;;
        --check) check=1 ;;
        *) echo "Unknown option: $option" >&2; exit 2 ;;
    esac
done
unit=/etc/systemd/system/fabric-rs.service
rescue=fabric-cutover-restore
[[ $digest =~ ^[0-9a-f]{64}$ ]]
[[ $(systemctl show fabric.service -p User --value) == "$account" ]]
[[ $(systemctl show fabric-rs.service -p LoadState --value) == not-found ]]
[[ ! -e $local_binary && ! -L $local_binary && ! -e $unit && ! -L $unit ]]
systemctl is-enabled --quiet fabric.service
systemctl is-active --quiet fabric.service
if [[ $binary != "$local_binary" ]]; then
    [[ $(dpkg-query -W -f='${db:Status-Status}' fabric-rs) == installed ]]
    [[ -f $binary && ! -L $binary ]]
    echo "$digest  $binary" | sha256sum -c -
    cmp "$binary" ./fabric-rs
fi
echo "$digest  fabric-rs" | sha256sum -c -
import_args=(--trial-store "$trial" --state "$state"
             --peer "$peer" --queue-admin "$operator")
if [[ -n ${FABRIC_GATE_CONFIG:-} ]]; then sudo -v; fi
gate_import "$account" "$input" "$PWD/fabric-rs" "${import_args[@]}" --check
if ((check)); then
    exec python3 gate-check.py "$peer" "$operator"
fi

sudo -v
python3 gate-check.py "$peer" "$operator"
# The trial's independent rescue timer must never start Go after cutover.
if systemctl is-active --quiet fabric-gate-restore.timer; then
    echo "Wait for the gate trial recovery timer to finish." >&2
    exit 1
fi
if [[ $binary == "$local_binary" ]]; then
    sudo -n install -o root -g root -m 0755 ./fabric-rs "$binary"
fi
echo "$digest  $binary" | sha256sum -c -
sudo -n "$binary" dns setup --user "$account"

# Go remains enabled until the new unit passes. A lost SSH session or a
# failed shell cannot strand the gate between stop and first startup.
restore() {
    echo "Cutover failed. Restoring Go and retaining Rust state for diagnosis." >&2
    sudo -n systemctl disable --now fabric-rs.service || true
    sudo -n systemctl enable --now fabric.service || return 1
    systemctl is-active --quiet fabric.service || return 1
    sudo -n systemctl stop "$rescue.timer" || true
}
sudo -n systemd-run --unit="$rescue" --on-active=180s --timer-property=AccuracySec=1s \
    /usr/bin/systemctl start fabric.service
systemctl is-active --quiet "$rescue.timer"
trap restore EXIT
sudo -n systemctl stop fabric.service
[[ $(systemctl is-active fabric.service) == inactive ]]
sha256sum "$input"/{config.json,device.key,cert.cbor} "$trial/mesh.cbor" >inputs.sha256
gate_import "$account" "$input" "$binary" "${import_args[@]}"
sha256sum -c inputs.sha256

# Order both directions so the two implementations cannot share a PeerId.
bash install-systemd.sh --system --print -u "$account" "${install_options[@]}" -s "$state" |
    sed '/^\[Unit\]$/a Conflicts=fabric.service\nAfter=fabric.service' >fabric-rs.service
sudo -n install -o root -g root -m 0644 fabric-rs.service "$unit"
sudo -n systemctl daemon-reload
sudo -n systemctl start fabric-rs.service
python3 gate-check.py "$peer" "$operator" --native "$state"
sha256sum -c inputs.sha256
systemctl is-active --quiet "$rescue.timer"
sudo -n systemctl stop "$rescue.timer"
systemctl is-active --quiet fabric-rs.service
[[ $(systemctl is-active fabric.service) == inactive ]]
sudo -n systemctl enable fabric-rs.service
sudo -n systemctl disable fabric.service
systemctl is-enabled --quiet fabric-rs.service
[[ $(systemctl is-enabled fabric.service) == disabled ]]
systemctl is-active --quiet fabric-rs.service
trap - EXIT
echo "Rust is active and enabled. Go is stopped and disabled."
