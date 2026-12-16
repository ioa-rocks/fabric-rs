#!/usr/bin/env bash
# The guest has a real system manager, no external NIC and no host disks.
set -euo pipefail
[[ ${INVOCATION_ID:-} && $(cat /etc/os-release) == ID=fabric-apt-lab ]] || exit 1
trap 'echo "Guest exit $?"; systemctl reboot --force --force' EXIT
cd /lab
user() { runuser -u fabric -- "$@"; }
state=/home/fabric/node
unit=fabric-rs.service
pid() { systemctl show -p MainPID --value "$unit"; }
status() { user /usr/bin/fabric-rs status --state "$state"; }
dpkg-deb -x old.deb /old
echo test >/tmp/pass
user /old/usr/bin/fabric-rs circle init --state "$state" --name lab --device desk \
    --listen /ip4/127.0.0.1/tcp/0 --passphrase-file /tmp/pass
bash install-systemd.sh --system --no-tun -u fabric -s "$state" -b /old/usr/bin/fabric-rs
first=$(pid)
dpkg -i old.deb
[[ $(pid) == "$first" && /proc/$first/exe -ef /usr/local/bin/fabric-rs ]]
peer=$(status | sed -n 's/^  "local": "\([^"]*\)".*/\1/p')
[[ -n $peer ]]
# Reject only the first packaged launch. The original binary must recover.
mkdir -p /etc/systemd/system/fabric-rs.service.d
reject=/etc/systemd/system/fabric-rs.service.d/reject.conf
cat >"$reject" <<'UNIT'
[Service]
ExecStartPre=/bin/grep -q /usr/local/bin/fabric-rs /etc/systemd/system/fabric-rs.service
UNIT
systemctl daemon-reload
if bash adopt.sh; then exit 1; fi
[[ /proc/$(pid)/exe -ef /usr/local/bin/fabric-rs ]]
rm "$reject"
systemctl daemon-reload
systemctl reset-failed "$unit"
for _ in {1..30}; do
    if status 2>/dev/null | grep -F "$peer"; then break; fi
    sleep .3
done
bash adopt.sh
second=$(pid)
[[ $second != "$first" && /proc/$second/exe -ef /usr/bin/fabric-rs ]]
[[ -f /usr/local/bin/fabric-rs.pre-apt ]]
dpkg -i new.deb
third=$(pid)
[[ $third != "$second" && /proc/$third/exe -ef /usr/bin/fabric-rs ]]
version=$(/usr/bin/fabric-rs --version)
for _ in {1..30}; do
    if report=$(status 2>/dev/null); then break; fi
    sleep .3
done
grep -F "\"local\": \"$peer\"" <<<"$report"
grep -F "\"agent\": \"fabric-rs/${version#* }\"" <<<"$report"
systemctl stop "$unit"
dpkg -i old.deb
[[ $(pid) == 0 ]]
bash install-systemd.sh --system --package --no-tun -u fabric -s "$state"
[[ /proc/$(pid)/exe -ef /usr/bin/fabric-rs ]]
dpkg --remove fabric-rs
[[ $(pid) == 0 && -f $state/identity.key ]]
echo FABRIC_APT_SERVICE_OK
