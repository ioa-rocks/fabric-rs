#!/usr/bin/env bash
# Offline nginx exercise with a private test certificate and Docker as SSH.
set -euo pipefail
[[ $# == 1 ]] || { echo "Usage: $0 PACKAGE.deb" >&2; exit 2; }
deb=$(realpath "$1")
cd "$(dirname "$0")/../../.."
lab=$(mktemp -d)
export GNUPGHOME=$lab/keys
cleanup() {
    if [[ -n ${container:-} ]]; then docker stop "$container" >/dev/null; fi
    gpgconf --kill gpg-agent || true
    rm -r -- "$lab"
}
trap cleanup EXIT
mkdir -m 700 "$GNUPGHOME" "$lab/bin"
gpg --batch --passphrase '' --quick-gen-key 'Fabric test <test@example.invalid>' ed25519 sign 1d
key=$(gpg --list-keys --with-colons | awk -F: '$1=="fpr"{print $10}')
for suite in fabric-canary fabric-other; do
    scripts/apt/publish.sh "$lab/$suite" "$suite" "$key" "$deb"
done

cat >"$lab/systemctl" <<'SH'
#!/bin/sh
if [ "$1" = is-active ]; then test -s /run/nginx.pid; else nginx -s reload; fi
SH
cat >"$lab/certbot" <<'SH'
#!/bin/bash
set -eu
mkdir -p /var/www/fabric-apt-acme/.well-known/acme-challenge
echo ok >/var/www/fabric-apt-acme/.well-known/acme-challenge/test
curl --retry 3 --retry-all-errors --resolve apt.example.invalid:80:127.0.0.1 \
    -fsS http://apt.example.invalid/.well-known/acme-challenge/test | grep -x ok
dir=/etc/letsencrypt/live/apt.example.invalid
mkdir -p "$dir"
openssl req -x509 -nodes -newkey rsa:2048 -days 1 -subj /CN=apt.example.invalid \
    -addext subjectAltName=DNS:apt.example.invalid -keyout "$dir/privkey.pem" -out "$dir/fullchain.pem" 2>/dev/null
cp "$dir/fullchain.pem" /usr/local/share/ca-certificates/test.crt
update-ca-certificates >/dev/null
SH
cat >"$lab/bin/ssh" <<'SH'
#!/bin/bash
set -eu
while [[ $1 != lab ]]; do shift; done
shift
exec docker exec -iu publisher "$container" bash -c "$*"
SH
chmod 0755 "$lab"/{systemctl,certbot,bin/ssh}
docker build -t fabric-nginx-lab:local - <<'IMAGE'
FROM ubuntu:24.04
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -yqq --no-install-recommends nginx openssl curl sudo rsync ca-certificates && useradd --create-home publisher
IMAGE
container=$(docker run --rm --network none -d -v "$lab/systemctl:/usr/local/bin/systemctl:ro" \
    -v "$lab/certbot:/usr/local/bin/certbot:ro" -v "$PWD/scripts/apt/nginx.sh:/setup:ro" \
    fabric-nginx-lab:local nginx -g 'daemon off;')
export container PATH="$lab/bin:$PATH"
docker exec "$container" bash /setup apt.example.invalid publisher
for suite in fabric-canary fabric-other fabric-canary; do
    scripts/apt/upload.sh lab "$lab/$suite" "$suite"
done
fetch() {
    docker exec "$container" curl --resolve apt.example.invalid:443:127.0.0.1 -fsS "https://apt.example.invalid/$1"
}
fetch "" | grep -Fx 'Fabric APT archive'
docker exec -u publisher "$container" sh -c \
    'echo "<title>Install Fabric</title>" >/srv/fabric-apt/releases/current/dists/install.html'
scripts/apt/upload.sh lab "$lab/fabric-canary" fabric-canary
fetch "" | grep -Fx '<title>Install Fabric</title>'
fetch dists/install.html | grep -Fx '<title>Install Fabric</title>'
for suite in fabric-canary fabric-other; do
    index=dists/$suite/InRelease
    fetch "$index" | cmp - "$lab/$suite/$index"
done
package=$(cd "$lab/fabric-canary" && echo pool/main/*.deb)
echo conflict >>"$lab/fabric-canary/$package"
if scripts/apt/upload.sh lab "$lab/fabric-canary" fabric-canary; then exit 1; fi
fetch "$package" | cmp - "$deb"
echo FABRIC_APT_SITE_OK
