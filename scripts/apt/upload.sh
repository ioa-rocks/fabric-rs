#!/usr/bin/env bash
# Push a snapshot produced by publish.sh over a known SSH connection.
# The remote publisher owns only the release tree. No sudo or private keys.
set -euo pipefail
[[ $# == 3 ]] || { echo "Usage: $0 HOST SNAPSHOT SUITE" >&2; exit 2; }
host=$1 dir=$(realpath "$2") suite=$3
[[ $host =~ ^[a-zA-Z0-9][a-zA-Z0-9@.-]*$ && $suite =~ ^fabric-[a-z0-9-]+$ ]]
[[ -d $dir/dists/$suite/main && -d $dir/pool/main && -f $dir/fabric.gpg ]]
gpgv --keyring "$dir/fabric.gpg" "$dir/dists/$suite/InRelease"
sshcmd=(ssh -T -o BatchMode=yes -o StrictHostKeyChecking=yes -o ClearAllForwardings=yes -o ConnectTimeout=10)
base=/srv/fabric-apt/releases
stage=$("${sshcmd[@]}" "$host" "mktemp -d $base/.incoming.XXXXXXXX")
[[ $stage =~ ^/srv/fabric-apt/releases/\.incoming\.[a-zA-Z0-9]+$ ]]
rsync -r --chmod=D755,F644 -e "${sshcmd[*]}" "$dir/fabric.gpg" "$dir/dists/$suite" "$dir/pool" "$host:$stage/"
"${sshcmd[@]}" "$host" bash -s -- "$stage" "$suite" <<'REMOTE'
set -euo pipefail
umask 022
cd /srv/fabric-apt/releases
exec 9<.
flock -n 9 || { echo "Concurrent publication" >&2; exit 1; }
stage=$1 suite=$2
gpgv --keyring "$stage/fabric.gpg" "$stage/$suite/InRelease"
grep -Fx "Suite: $suite" "$stage/$suite/InRelease"
# Preserve other suites and previously published package bytes.
next=$(mktemp -d snapshot.XXXXXXXX)
if [[ -L current ]]; then
    cmp current/fabric.gpg "$stage/fabric.gpg" || { echo 'Archive key changed' >&2; exit 1; }
    cp -al current/. "$next/"
else
    mkdir -p "$next/dists" "$next/pool/main"
    mv "$stage/fabric.gpg" "$next/"
fi
for file in "$stage"/pool/main/*.deb; do
    dest=$next/pool/main/${file##*/}
    if [[ -e $dest ]]; then
        cmp "$file" "$dest" || { echo "Immutable package changed: $dest" >&2; exit 1; }
    else
        mv "$file" "$dest"
    fi
done
if [[ -d $next/dists/$suite ]]; then mv "$next/dists/$suite" "$stage/old-index"; fi
mv "$stage/$suite" "$next/dists/"
chmod 0755 "$next"
ln -s "$next" "$stage/link"
mv -T "$stage/link" current
rm -r -- "$stage"
echo "Published $suite in $next"
REMOTE
