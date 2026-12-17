#!/usr/bin/env bash
# Publish the user guide and public canary settings, preserving every signed index.
set -euo pipefail
[[ $# == 2 ]] || { echo "Usage: $0 SSH_HOST PUBLIC_KEY.gpg" >&2; exit 2; }
host=$1 key=$(realpath "$2")
[[ $host =~ ^[a-zA-Z0-9][a-zA-Z0-9@.-]*$ ]]
cd "$(dirname "$0")/../.."
lab=$(mktemp -d)
trap 'rm -rf -- "$lab"' EXIT
pin=D9BA8474D45AAB4228C00065EA50F1956C10C51A
scripts/apt/source.sh "$lab/client" https://apt.ioa.rocks fabric-canary "$pin"
cp "$key" "$lab/client/fabric.gpg"
python3 - "$lab/client" <<'PY'
from html import escape
from pathlib import Path
import subprocess
import sys

out = Path(sys.argv[1])
readme = Path("README.md").read_text()
block = readme.split("<!-- apt-install -->\n```bash\n")[1].split("\n```\n<!-- /apt-install -->")[0]
checks = block.split("<<'SUMS'\n")[1].split("\nSUMS\n")[0]
subprocess.run(["sha256sum", "--strict", "-c", "-"], text=True, input=checks+"\n", cwd=out, check=True)
desktop = readme.split("<!-- apt-desktop -->\n```bash\n")[1].split("\n```\n<!-- /apt-desktop -->")[0]
template = Path("scripts/apt/guide.html").read_text().replace("@DESKTOP@", escape(desktop))
(out / "install.html").write_text(template.replace("@INSTALL@", escape(block)))
PY
# Use the same lock and snapshot layout as upload.sh. Transfer public files only.
sshcmd=(ssh -T -o BatchMode=yes -o StrictHostKeyChecking=yes -o ClearAllForwardings=yes -o ConnectTimeout=10)
base=/srv/fabric-apt/releases
stage=$("${sshcmd[@]}" "$host" "mktemp -d $base/.incoming.XXXXXXXX")
[[ $stage =~ ^/srv/fabric-apt/releases/\.incoming\.[a-zA-Z0-9]+$ ]]
rsync -r --chmod=F644 -e "${sshcmd[*]}" "$lab/client"/{fabric.gpg,fabric.sources,fabric.pref,install.html} "$host:$stage/"
"${sshcmd[@]}" "$host" bash -s -- "$stage" <<'REMOTE'
set -euo pipefail
cd /srv/fabric-apt/releases
exec 9<.
flock -n 9 || { echo 'Concurrent publication' >&2; exit 1; }
stage=$1
[[ -L current ]]
cmp "$stage/fabric.gpg" current/fabric.gpg
gpgv --keyring "$stage/fabric.gpg" current/dists/fabric-canary/InRelease
next=$(mktemp -d snapshot.XXXXXXXX)
cp -al current/. "$next/"
for file in fabric.sources fabric.pref install.html; do
    mv -T "$stage/$file" "$next/dists/$file"
done
chmod 0755 "$next"
ln -s "$next" "$stage/link"
mv -T "$stage/link" current
rm -r -- "$stage"
echo "Published /dists/install.html in $next"
REMOTE
