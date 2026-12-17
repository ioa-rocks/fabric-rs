#!/usr/bin/env bash
# Build and install the node CLI for one account. No enrollment or systemd changes.
set -euo pipefail

usage() {
    echo 'Usage: ./install.sh [--uninstall]'
    echo 'Install or update ~/.local/bin/fabric-rs. Use --uninstall to remove this copy.'
}
die() { echo "$*" >&2; exit 1; }

(( $# <= 1 )) || { usage >&2; exit 2; }
case ${1:-} in
    --help|-h) usage; exit 0 ;;
    --uninstall|'') ;;
    *) usage >&2; exit 2 ;;
esac
(( EUID != 0 )) || die "Run as your own user without sudo."
[[ $HOME == /* ]] || die "Set HOME to an absolute path."
cd -- "$(dirname -- "$0")"
dest=$HOME/.local/bin/fabric-rs
receipt=$HOME/.local/bin/.fabric-rs.install-sha256
unit=${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/fabric-rs.service

check_destination() {
    # The user service installer manages this same executable. Never take it over.
    if [[ -e $unit || -L $unit ]]; then
        die "Found a Fabric user unit at $unit. Use the service instructions in docs/services.md."
    fi
    for file in "$dest" "$receipt"; do
        [[ ! -L $file && ( ! -e $file || -f $file ) ]] || die "Unexpected file type at $file"
    done
    if [[ -f $receipt ]]; then
        [[ -f $dest ]] && sha256sum < "$dest" | cmp -s - "$receipt" ||
            die "Installed binary is missing or changed. Check $dest and $receipt."
    elif [[ -e $dest ]]; then
        die "Refusing to overwrite an unmanaged binary at $dest."
    elif [[ ${1:-} == --uninstall ]]; then
        die "No installation found at $dest."
    fi
}

check_destination "$@"
if [[ ${1:-} == --uninstall ]]; then
    rm -- "$dest" "$receipt"
    echo "Removed $dest. Workspaces are unchanged."
    exit 0
fi

command -v cargo >/dev/null || die "Install Rust and Cargo first. See README.md."
cargo build --locked --release --bin fabric-rs --target-dir target
target/release/fabric-rs --version

# Stage beside the destination so the replacement is a single rename.
check_destination "$@"
mkdir -p -- "${dest%/*}"
stage=$(mktemp -d "${dest%/*}/.fabric-rs.XXXXXXXX")
trap 'rm -f -- "$stage/bin" "$stage/hash"; rmdir -- "$stage"' EXIT
install -m 0755 target/release/fabric-rs "$stage/bin"
sha256sum < "$stage/bin" > "$stage/hash"
mv -fT -- "$stage/bin" "$dest"
mv -fT -- "$stage/hash" "$receipt"
echo "Installed $dest. See README.md for a first run."
if [[ $(command -v fabric-rs || true) != "$dest" ]]; then
    echo "Use the full path or put $HOME/.local/bin first on PATH."
fi
