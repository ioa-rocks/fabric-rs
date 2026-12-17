#!/usr/bin/env bash
# Assemble a fresh, static APT suite locally. Uploading is a separate step.
set -euo pipefail
export LC_ALL=C
umask 022
if (( $# < 4 )); then
    echo "Usage: $0 NEW_DIRECTORY SUITE SIGNING_FINGERPRINT PACKAGE.deb ..." >&2
    exit 2
fi
out=$1 suite=$2 key=$3
shift 3
[[ $suite =~ ^fabric-[a-z0-9-]+$ && $key =~ ^[A-Fa-f0-9]{40}$ ]] ||
    { echo "Expected fabric-<suite> and a full OpenPGP fingerprint" >&2; exit 2; }
[[ ! -e $out ]] || { echo "Choose a new output directory" >&2; exit 1; }
tmp=$(mktemp -d -- "${out}.XXXXXXXX")
trap 'if [[ -d $tmp ]]; then rm -r -- "$tmp"; fi' EXIT
mkdir -p "$tmp/pool/main"
has_node=0
for deb in "$@"; do
    package=$(dpkg-deb -f "$deb" Package)
    case $package in
        fabric-rs) has_node=1 ;;
        fabric-gtk)
            [[ $suite == fabric-canary || $suite == fabric-lab ]] ||
                { echo "Desktop packages belong in the canary or lab only" >&2; exit 1; } ;;
        *) echo "Unsupported package $package" >&2; exit 1 ;;
    esac
    arch=$(dpkg-deb -f "$deb" Architecture)
    version=$(dpkg-deb -f "$deb" Version)
    [[ $arch =~ ^[a-z0-9]+$ && $version =~ ^[0-9][a-zA-Z0-9.+~-]*$ ]]
    file="$tmp/pool/main/${package}_${version}_$arch.deb"
    [[ ! -e $file ]] || { echo "Duplicate $package $version/$arch" >&2; exit 1; }
    install -m 0644 "$deb" "$file"
done
(( has_node )) || { echo "Include the node package in every snapshot" >&2; exit 1; }
(
    cd "$tmp"
    dist=dists/$suite
    arches=$(printf '%s\n' pool/main/*.deb | sed 's/.*_//;s/\.deb$//' | sort -u)
    for arch in $arches; do
        index=$dist/main/binary-$arch
        mkdir -p "$index"
        dpkg-scanpackages --multiversion --arch "$arch" pool/main /dev/null >"$index/Packages"
        gzip -n -9c "$index/Packages" >"$index/Packages.gz"
    done
    {
        echo "Origin: Fabric"
        echo "Label: Fabric"
        echo "Suite: $suite"
        echo "Codename: $suite"
        echo "Architectures: ${arches//$'\n'/ }"
        echo "Components: main"
        echo "Valid-Until: $(date -Ru -d '+14 days')"
        apt-ftparchive release "$dist"
    } >Release
    mv Release "$dist/"
    gpg --local-user "$key" --digest-algo SHA256 --clearsign --output "$dist/InRelease" "$dist/Release"
    gpg --export-options export-minimal --export "$key" >fabric.gpg
    gpgv --keyring "$PWD/fabric.gpg" "$dist/InRelease"
)
chmod 0755 "$tmp"
mv -T "$tmp" "$out"
