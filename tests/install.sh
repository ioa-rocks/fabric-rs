#!/usr/bin/env bash
# Smoke-test the actual release install under a disposable account directory.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$(mktemp -d)
pid=
cleanup() {
    if [[ -n $pid ]]; then
        kill "$pid" 2>/dev/null || true
        wait "$pid" || true
    fi
    rm -rf -- "$root"
}
trap cleanup EXIT
export CARGO_HOME=${CARGO_HOME:-$HOME/.cargo} RUSTUP_HOME=${RUSTUP_HOME:-$HOME/.rustup}
export HOME="$root/test home %U" XDG_CONFIG_HOME="$root/config"
export XDG_DATA_HOME="$HOME/.local/share" XDG_STATE_HOME="$HOME/.local/state"
bin=$HOME/.local/bin/fabric-rs
unit=$XDG_CONFIG_HOME/systemd/user/fabric-rs.service
workspace=$XDG_DATA_HOME/fabric-rs
refuse() {
    if ./install.sh "$@"; then
        echo "Unexpected installer success" >&2
        exit 1
    fi
}
mkdir -p "${bin%/*}" "${unit%/*}"
echo existing > "$bin"
refuse
refuse --uninstall
grep -qx existing "$bin"
rm "$bin"
ln -s "$root/absent" "$bin"
refuse
unlink "$bin"

./install.sh
"$bin" --version
[[ ! -e $workspace && ! -e $unit ]]
touch "$unit"
refuse
refuse --uninstall
rm "$unit"

# The first run in the README, with a disposable passphrase for automation.
umask 077
echo temporary > "$root/pass"
"$bin" circle init --state "$workspace" --name lab --device desk \
    --listen /ip4/127.0.0.1/tcp/0 --passphrase-file "$root/pass"
"$bin" up --state "$workspace" --no-tun > "$root/log" 2>&1 &
pid=$!
for _ in {1..100}; do
    [[ -S $workspace/store/control.sock ]] && break
    sleep 0.1
done
"$bin" status --state "$workspace" > "$root/status"
grep -q '"desk"' "$root/status"
kill -INT "$pid"
wait "$pid"
pid=
sha256sum "$workspace/identity.key" > "$root/original"

./install.sh
cp "$bin" "$root/saved"
echo edited >> "$bin"
refuse
refuse --uninstall
mv "$root/saved" "$bin"
./install.sh --uninstall
[[ ! -e $bin && ! -e $unit ]]
sha256sum -c "$root/original"
echo "Installation, loopback startup, upgrade, file protection and removal passed."
