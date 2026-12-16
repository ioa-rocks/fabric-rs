#!/usr/bin/env bash
# A diskless x86_64 Linux guest. No sudo, host units, host disks or NIC.
set -euo pipefail
cd "$(dirname "$0")/../.."
: "${FABRIC_VM_KERNEL:?select a readable x86_64 kernel with built-in TUN and initramfs}"
qemu=${FABRIC_VM_QEMU:-qemu-system-x86_64}
firmware=()
if [[ -n ${FABRIC_VM_BIOS:-} ]]; then firmware=(-L "$FABRIC_VM_BIOS"); fi
case ${1:-} in
    ""|swap) ;;
    *) echo "Usage: $0 [swap]" >&2; exit 2 ;;
esac
cargo build --locked
lab=$(mktemp -d)
trap 'rm -rf "$lab"' EXIT
root=$lab/root
mkdir -p "$root"/{dev,proc,sys,run,etc/{systemd/system,pam.d},usr/{bin,sbin,lib/systemd,local/bin},var/{tmp,log,lib},home,tmp}
ln -s /run "$root/var/run"
ln -s usr/bin "$root/bin"
ln -s usr/sbin "$root/sbin"
ln -s usr/lib "$root/lib"
ln -s usr/lib64 "$root/lib64"
chmod 1777 "$root/tmp" "$root/var/tmp"
strip -o "$root/fabric-rs" target/debug/fabric-rs
cp scripts/install-systemd.sh "$root/install"
cp tests/interop/systemd/guest.sh "$root/guest"
if [[ ${1:-} == swap ]]; then
    cp tests/interop/systemd/swap.sh "$root/swap"
    cp scripts/gate-trial.sh "$root/gate-trial.sh"
    cp tests/interop/systemd/trial.sh "$root/trial.sh"
    (cd ../fabric && CGO_ENABLED=0 go build -mod=readonly -ldflags '-s -w' -o "$root/fabric-go" ./cmd/fabric)
fi
cp /usr/bin/busybox "$root/usr/bin/"
for tool in sh cat cut sed grep head awk ip sleep chown touch ln nsenter reboot mount cmp cp df rmdir sha256sum unlink; do
    ln -s busybox "$root/usr/bin/$tool"
done
# Copy just the runtime closure. No host account, machine ID or unit files.
bins=("$root/fabric-rs")
copy_bin() {
    cp -L "$1" "$root$2"
    bins+=("$1")
}
for tool in systemctl systemd-run bash runuser id env resolvectl dbus-daemon flock; do
    copy_bin "$(command -v "$tool")" "/usr/bin/$tool"
done
for tool in chmod install mkdir mktemp mv realpath rm timeout; do
    copy_bin "$(command -v "gnu$tool" || command -v "$tool")" "/usr/bin/$tool"
done
for tool in systemd systemd-executor systemd-resolved; do
    copy_bin "/usr/lib/systemd/$tool" "/usr/lib/systemd/$tool"
done
mkdir -p "$root"/{etc/polkit-1/rules.d,usr/{lib/polkit-1,share/polkit-1/{rules.d,actions}}}
copy_bin /usr/lib/polkit-1/polkitd /usr/lib/polkit-1/polkitd
cp /usr/share/polkit-1/actions/org.freedesktop.resolve1.policy "$root/usr/share/polkit-1/actions/"
cp tests/interop/systemd/bus.conf "$root/bus.conf"
source tests/interop/systemd/ssh.sh
pam=/usr/lib/x86_64-linux-gnu/security/pam_permit.so
mkdir -p "$root${pam%/*}"
copy_bin "$pam" "$pam"
for lib in /usr/lib/x86_64-linux-gnu/{libmount.so.1,libkmod.so.2,libacl.so.1,libseccomp.so.2,libcap.so.2,libblkid.so.1}; do
    copy_bin "$lib" "$lib"
done
ldd "${bins[@]}" | awk '$2 == "=>" && $3 ~ /^\// {print $3} $1 ~ /^\// && $1 !~ /:$/ {print $1}' |
    sort -u | while read -r dep; do
        dest=$dep
        if [[ $dest == /lib* ]]; then dest=/usr$dest; fi
        mkdir -p "$root${dest%/*}"
        cp -L "$dep" "$root$dest"
    done
cat >"$root/etc/passwd" <<'USERS'
root:x:0:0:root:/root:/bin/bash
systemd-resolve:x:300:300:Resolver:/tmp:/bin/false
sshd:x:302:302:SSH:/run/sshd:/bin/false
polkitd:x:301:301:Authority:/tmp:/bin/false
fabric:x:1000:1000:Fabric:/home/fabric:/bin/bash
nobody:x:65534:65534:nobody:/:/bin/false
USERS
printf 'root:x:0:\nfabric:x:1000:\nnogroup:x:65534:\n' >"$root/etc/group"
printf 'systemd-resolve:x:300:\npolkitd:x:301:\nsshd:x:302:\n' >>"$root/etc/group"
printf 'passwd: files\ngroup: files\nhosts: files\n' >"$root/etc/nsswitch.conf"
printf 'auth required pam_permit.so\naccount required pam_permit.so\nsession required pam_permit.so\n' >"$root/etc/pam.d/runuser"
printf 'ID=fabric-lab\nNAME="Fabric lab"\n' >"$root/etc/os-release"
echo "nameserver 127.0.0.53" >"$root/etc/resolv.conf"
echo "127.0.0.1 localhost" >"$root/etc/hosts"
ln -s /proc/self/mounts "$root/etc/mtab"
for unit in sysinit basic network-online multi-user; do
    printf '[Unit]\nDescription=%s\nDefaultDependencies=no\n' "$unit" >"$root/etc/systemd/system/$unit.target"
done
cat >"$root/etc/systemd/system/dbus.socket" <<'UNIT'
[Unit]
Description=Guest system bus socket
DefaultDependencies=no
[Socket]
ListenStream=/run/dbus/system_bus_socket
UNIT
cat >"$root/etc/systemd/system/dbus.service" <<'UNIT'
[Unit]
Description=Guest system bus
Requires=dbus.socket
After=dbus.socket
DefaultDependencies=no
[Service]
Type=notify
ExecStart=/usr/bin/dbus-daemon --config-file=/bus.conf --address=systemd: --nofork --nopidfile --systemd-activation
UNIT
cat >"$root/etc/systemd/system/lab.service" <<'UNIT'
[Unit]
Description=Fabric service test
DefaultDependencies=no
[Service]
Type=oneshot
StandardOutput=tty
StandardError=tty
TTYPath=/dev/console
ExecStart=/bin/bash /guest
TimeoutStartSec=210s
UNIT
cat >"$root/init" <<'INIT'
#!/bin/sh
mount -t devtmpfs devtmpfs /dev
mount -t proc proc /proc
mount -t sysfs sysfs /sys
ip link set lo up
exec /usr/lib/systemd/systemd --system
INIT
chmod +x "$root/init"
(cd "$root" && find . -print0 | cpio --null --quiet -o -H newc -R 0:0 | gzip -1 >"$lab/initrd")
timeout 240 "$qemu" -machine pc -accel tcg -cpu max -m 2048 -nodefaults \
    "${firmware[@]}" -display none -serial stdio -nic none -no-reboot \
    -kernel "$FABRIC_VM_KERNEL" -initrd "$lab/initrd" \
    -append 'console=ttyS0 quiet panic=1 systemd.unit=lab.service systemd.log_target=console systemd.default_standard_output=tty systemd.default_standard_error=tty systemd.log_color=0' \
    | tee "$lab/console"
grep -q '^FABRIC_SERVICE_OK' "$lab/console"
