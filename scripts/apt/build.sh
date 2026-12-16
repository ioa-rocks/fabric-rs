#!/usr/bin/env bash
# Native builds only. Build on the oldest supported distribution for this CPU.
set -euo pipefail
umask 022
cd "$(dirname "$0")/../.."
[[ $# == 1 ]] || { echo "Usage: $0 DEBIAN_VERSION" >&2; exit 2; }
version=$1
[[ ${DEBEMAIL:-root@localhost} =~ ^[[:alnum:]_.+-]+@[[:alnum:].-]+$ ]] || { echo "Invalid DEBEMAIL" >&2; exit 2; }
dpkg --validate-version "$version"
[[ $version =~ ^[0-9][a-zA-Z0-9.+~-]*$ ]] || exit 2
arch=$(dpkg --print-architecture)
revision=$(git describe --always --dirty --abbrev=12 --match='')
export FABRIC_BUILD="$version $revision"
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}
cargo build --locked --release --bin fabric-rs
out=$PWD/target/deb
mkdir -p "$out"
dest="$out/fabric-rs_${version}_$arch.deb"
[[ ! -e $dest ]] || { echo "Refusing to overwrite $dest" >&2; exit 1; }
tmp=$(mktemp -d "$out/.build.XXXXXXXX")
trap 'rm -r -- "$tmp"' EXIT
root=$tmp/pkg
mkdir -p "$root"/{DEBIAN,usr/bin,usr/share/doc/fabric-rs}
strip -o "$root/usr/bin/fabric-rs" "${CARGO_TARGET_DIR:-target}/release/fabric-rs"
chmod 0755 "$root/usr/bin/fabric-rs"
[[ $("$root/usr/bin/fabric-rs" --version) == "fabric-rs $FABRIC_BUILD" ]]
install -m 0644 LICENSE "$root/usr/share/doc/fabric-rs/copyright"
install -m 0755 scripts/apt/{postinst,prerm} "$root/DEBIAN/"
# Derive the libc and compiler runtime requirements from the actual binary.
mkdir "$tmp/debian"
echo 'Source: fabric-rs' >"$tmp/debian/control"
deps=$(cd "$tmp" && dpkg-shlibdeps -O pkg/usr/bin/fabric-rs)
[[ $deps == shlibs:Depends=?* ]]
cat >"$root/DEBIAN/control" <<CONTROL
Package: fabric-rs
Version: $version
Architecture: $arch
Section: net
Priority: optional
Maintainer: Fabric package builder <${DEBEMAIL:-root@localhost}>
Depends: ${deps#shlibs:Depends=}, init-system-helpers
Description: Fabric node and command-line client
 Rust implementation of Fabric with circle management, Vault and Astral.
CONTROL
dpkg-deb --build --root-owner-group -Zxz -z4 "$root" "$tmp/package.deb"
ln "$tmp/package.deb" "$dest"
echo "$dest"
