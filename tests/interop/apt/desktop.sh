#!/usr/bin/env bash
# Verify the canary co-indexes both packages while gate suites stay node-only.
set -euo pipefail
[[ $# == 2 ]] || { echo "Usage: $0 NODE.deb DESKTOP.deb" >&2; exit 2; }
node=$(realpath "$1")
desktop=$(realpath "$2")
cd "$(dirname "$0")/../../.."
tmp=$(mktemp -d)
export GNUPGHOME=$tmp/keys
trap 'gpgconf --kill gpg-agent || true; rm -rf -- "$tmp"' EXIT
mkdir -m700 "$GNUPGHOME"
gpg --batch --passphrase '' --quick-gen-key 'Fabric lab <test@example.invalid>' ed25519 sign 1d
key=$(gpg --list-keys --with-colons | awk -F: '$1=="fpr"{print $10}')
publish=scripts/apt/publish.sh
"$publish" "$tmp/combined" fabric-canary "$key" "$node" "$desktop"
for package in "$node" "$desktop"; do
    name=$(dpkg-deb -f "$package" Package)
    version=$(dpkg-deb -f "$package" Version)
    arch=$(dpkg-deb -f "$package" Architecture)
    file=pool/main/${name}_${version}_$arch.deb
    cmp "$package" "$tmp/combined/$file"
    grep -Fx "Filename: $file" "$tmp/combined/dists/fabric-canary/main/binary-$arch/Packages"
done
"$publish" "$tmp/gate" fabric-gate-test "$key" "$node"
if "$publish" "$tmp/no-gui" fabric-gate-test "$key" "$node" "$desktop"; then exit 1; fi
if "$publish" "$tmp/no-node" fabric-canary "$key" "$desktop"; then exit 1; fi
if "$publish" "$tmp/duplicate" fabric-canary "$key" "$node" "$desktop" "$desktop"; then exit 1; fi
echo "Canary package and gate isolation checks passed."
