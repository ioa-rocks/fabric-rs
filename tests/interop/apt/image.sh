#!/usr/bin/env bash
# Build the disposable root filesystem inside the container, not on the host.
set -euo pipefail
[[ -f /.dockerenv && $PWD == / && -d /fixtures ]]
mkdir -p /lab /etc/systemd/system
cp /fixtures/{guest.sh,install-systemd.sh,adopt.sh,old.deb,new.deb} /lab/
echo ID=fabric-apt-lab >/etc/os-release
for unit in sysinit basic multi-user network-online; do
    printf '[Unit]\nDescription=%s\nDefaultDependencies=no\n' "$unit" >"/etc/systemd/system/$unit.target"
done
cat >/etc/systemd/system/lab.service <<'UNIT'
[Unit]
Description=APT installation and restart
DefaultDependencies=no
[Service]
Type=oneshot
StandardOutput=tty
StandardError=tty
TTYPath=/dev/console
ExecStart=/bin/bash /lab/guest.sh
TimeoutStartSec=210s
UNIT
cat >/init <<'INIT'
#!/bin/sh
mount -t devtmpfs devtmpfs /dev
mount -t proc proc /proc
mount -t sysfs sysfs /sys
ip link set lo up
exec /usr/lib/systemd/systemd --system
INIT
chmod +x /init
find . -xdev ! -name .dockerenv -print0 | cpio --null --quiet -o -H newc
