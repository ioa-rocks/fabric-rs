#!/usr/bin/env bash
# Supply two packages built with scripts/apt/build.sh. No host APT changes.
set -euo pipefail
if [[ $# != 2 ]]; then echo "Usage: $0 OLD.deb NEW.deb" >&2; exit 2; fi
old=$(realpath "$1")
new=$(realpath "$2")
cd "$(dirname "$0")/../.."
dpkg --compare-versions "$(dpkg-deb -f "$old" Version)" lt "$(dpkg-deb -f "$new" Version)"
lab=$(mktemp -d)
export GNUPGHOME=$lab/keys
trap 'gpgconf --kill gpg-agent || true; rm -r -- "$lab"' EXIT
dir=$lab/fixtures
mkdir -m 700 "$GNUPGHOME" "$dir"
gpg --batch --passphrase '' --quick-gen-key 'Fabric lab <test@example.invalid>' ed25519 sign 1d
key=$(gpg --list-keys --with-colons | awk -F: '$1=="fpr"{print $10}')
scripts/apt/publish.sh "$dir/r1" fabric-lab "$key" "$old"
scripts/apt/publish.sh "$dir/r2" fabric-lab "$key" "$old" "$new"
scripts/apt/source.sh "$dir/cfg" https://apt.example.invalid fabric-lab "$key"
cp tests/interop/apt/client.sh "$dir/"
openssl req -x509 -nodes -newkey rsa:2048 -days 1 -subj /CN=apt.example.invalid \
    -addext subjectAltName=DNS:apt.example.invalid -keyout "$dir/tls.key" -out "$dir/cert.crt" 2>/dev/null
docker build -t fabric-apt-vm:local tests/interop/apt
docker run --rm --network none -v "$dir:/fixtures:ro" fabric-apt-vm:local bash /fixtures/client.sh
if [[ -n ${FABRIC_VM_KERNEL:-} ]]; then tests/interop/apt/vm.sh "$old" "$new"; fi
