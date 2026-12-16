#!/usr/bin/env bash
# Only run inside the disposable, network-isolated Ubuntu container.
set -euo pipefail
[[ -f /.dockerenv && -d /fixtures && ! -d /run/systemd/system ]]
cd /fixtures
cp cert.crt /usr/local/share/ca-certificates/fabric-test.crt
update-ca-certificates >/dev/null
echo '127.0.0.1 apt.example.invalid' >>/etc/hosts
install -m 0644 cfg/fabric.sources /etc/apt/sources.list.d/
install -m 0644 cfg/fabric.pref /etc/apt/preferences.d/
install -D -m 0644 r1/fabric.gpg /etc/apt/keyrings/fabric.gpg
cp -r r1 /repo
cd /repo
python3 - <<'PY' &
import http.server, ssl
ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain('/fixtures/cert.crt','/fixtures/tls.key')
class Handler(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        # Both test snapshots may have been generated within one second.
        del self.headers['If-Modified-Since']
        super().do_GET()
server=http.server.ThreadingHTTPServer(('127.0.0.1',443),Handler)
server.socket=ctx.wrap_socket(server.socket,server_side=True)
server.serve_forever()
PY
sleep .5
update() { apt-get -o Acquire::Retries=0 --error-on=any update; }
# Even a correctly signed archive must match the independent pin.
sed -i 's/ [A-F0-9]\{40\}$/ 0000000000000000000000000000000000000000/' /etc/apt/sources.list.d/fabric.sources
if update; then exit 1; fi
cp /fixtures/cfg/fabric.sources /etc/apt/sources.list.d/
update
apt-cache policy fabric-rs
apt-get -qy install fabric-rs
before=$(fabric-rs --version)
echo "$before"
cp -r /fixtures/r2/. .
# An invalid signature must not advance the index.
sed -i 's/Label: Fabric/Label: Changed/' dists/fabric-lab/InRelease
if update; then exit 1; fi
cp /fixtures/r2/dists/fabric-lab/InRelease dists/fabric-lab/
update
apt-cache policy fabric-rs
unattended-upgrade -v
[[ $(fabric-rs --version) == "$before" ]]
install -m 0644 /fixtures/cfg/52fabric /etc/apt/apt.conf.d/
candidate=$(apt-cache policy fabric-rs | awk '/Candidate:/{print $2}')
[[ $candidate != "$(dpkg-query -W -f='${Version}' fabric-rs)" ]]
file=$(find pool -name "fabric-rs_${candidate}_*.deb")
printf 'broken' | dd of="$file" conv=notrunc status=none
if apt-get -y --only-upgrade install fabric-rs; then exit 1; fi
[[ $(fabric-rs --version) == "$before" ]]
cp "/fixtures/r2/$file" "$file"
unattended-upgrade -v
[[ $(dpkg-query -W -f='${Version}' fabric-rs) == "$candidate" ]]
fabric-rs --version | grep -F "fabric-rs $candidate "
echo FABRIC_APT_OK
