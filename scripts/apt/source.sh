#!/usr/bin/env bash
# Render files for review. Installing the unattended-upgrades fragment is optional.
set -euo pipefail
if [[ $# != 4 ]]; then
    echo "Usage: $0 NEW_DIRECTORY HTTPS_URL SUITE SIGNING_FINGERPRINT" >&2
    exit 2
fi
out=$1 uri=$2 suite=$3 key=${4^^}
[[ $uri =~ ^https://([a-zA-Z0-9.-]+)(/[a-zA-Z0-9./_-]*)?$ ]] ||
    { echo "Expected a dedicated HTTPS repository URL" >&2; exit 2; }
host=${BASH_REMATCH[1]}
[[ $suite =~ ^fabric-[a-z0-9-]+$ && $key =~ ^[A-F0-9]{40}$ ]] ||
    { echo "Expected fabric-<suite> and a full OpenPGP fingerprint" >&2; exit 2; }
mkdir "$out"
cat >"$out/fabric.sources" <<SOURCE
Types: deb
URIs: $uri
Suites: $suite
Components: main
Signed-By: /etc/apt/keyrings/fabric.gpg $key
SOURCE
cat >"$out/fabric.pref" <<PREF
Package: fabric-rs
Pin: origin "$host"
Pin-Priority: 500

Package: *
Pin: origin "$host"
Pin-Priority: -1
PREF
echo "Unattended-Upgrade::Origins-Pattern:: \"origin=Fabric,archive=$suite,site=$host\";" >"$out/52fabric"
