#!/usr/bin/env bash
set -euo pipefail
: "${FABRIC_VM_KERNEL:?set to a readable x86_64 kernel with initramfs support}"
firmware=()
if [[ -n ${FABRIC_VM_BIOS:-} ]]; then firmware=(-L "$FABRIC_VM_BIOS"); fi
dir=$(mktemp -d)
trap 'rm -r -- "$dir"' EXIT
cp scripts/install-systemd.sh scripts/apt/adopt.sh tests/interop/apt/{guest,image}.sh "$dir/"
cp "$1" "$dir/old.deb"
cp "$2" "$dir/new.deb"
docker run --rm --network none -v "$dir:/fixtures:ro" fabric-apt-vm:local \
    bash /fixtures/image.sh | gzip -1 >"$dir/ramdisk"
timeout 240 "${FABRIC_VM_QEMU:-qemu-system-x86_64}" -machine pc -accel tcg -cpu max \
    -m 2048 -nodefaults "${firmware[@]}" -display none -serial stdio -nic none -no-reboot \
    -kernel "$FABRIC_VM_KERNEL" -initrd "$dir/ramdisk" \
    -append 'console=ttyS0 quiet panic=1 systemd.unit=lab.service systemd.log_target=console systemd.default_standard_output=tty systemd.default_standard_error=tty systemd.log_color=0' \
    | tee "$dir/console"
grep -q '^FABRIC_APT_SERVICE_OK' "$dir/console"
