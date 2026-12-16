#!/usr/bin/env bash
# One-time, explicit migration of the system unit created by install-systemd.sh.
# Keep the original unit and binary for an operator to restore if necessary.
set -euo pipefail
die() { echo "$*" >&2; exit 1; }
unit=fabric-rs.service
path=/etc/systemd/system/$unit
old=/usr/local/bin/fabric-rs
new=/usr/bin/fabric-rs
(( EUID == 0 )) || die "Run as root after installing the fabric-rs package"
[[ -x $new && -f $old && ! -L $old && -f $path && ! -L $path ]] || die "Expected native installation and package"
[[ ! -e $old.pre-apt && ! -e $path.pre-apt ]] || die "Existing pre-apt backup"
exec 9</usr/local/bin
flock -n 9 || die "Another deployment is active"
pid() { systemctl show "$unit" -p MainPID --value; }
previous=$(pid)
[[ /proc/$previous/exe -ef $old ]] || die "Expected a running native system unit"
mapfile -d '' -t args <"/proc/$previous/cmdline"
[[ ${args[1]} == up && ${args[2]} == --state && ${args[3]} == /* ]] || die "Unexpected service arguments"
account=$(systemctl show "$unit" -p User --value)
[[ -n $account && $(id -u "$account") != 0 ]] || die "Expected a non-root account"
identity() {
    timeout 6 runuser -u "$account" -- "$new" status --state "${args[3]}" |
        sed -n 's/^  "local": "\([[:alnum:]]*\)".*/\1/p'
}
peer=$(identity)
[[ -n $peer ]] || die "Missing device identity"
grep -q '^ExecStart=:"/usr/local/bin/fabric-rs" up --state ' "$path" || die "Unexpected unit"
tmp=$(mktemp "$path.XXXXXXXX")
trap 'rm -f "$tmp"' EXIT
sed 's|^ExecStart=:"/usr/local/bin/fabric-rs" |ExecStart=:"/usr/bin/fabric-rs" |' "$path" >"$tmp"
chmod 0644 "$tmp"
ln "$path" "$path.pre-apt"
rollback() {
    trap - EXIT
    echo "Restoring the original system service" >&2
    mv -T "$path.pre-apt" "$path"
    systemctl daemon-reload
    systemctl restart "$unit"
}
trap rollback EXIT
mv -T "$tmp" "$path"
systemctl daemon-reload
systemctl restart "$unit"
for _ in {1..30}; do
    now=$(pid)
    if [[ $now != "$previous" && /proc/$now/exe -ef $new && $(identity 2>/dev/null) == "$peer" ]]; then
        mv -T "$old" "$old.pre-apt"
        trap - EXIT
        echo "Package active on $peer. Previous unit and executable saved with .pre-apt suffix."
        exit 0
    fi
    sleep .5
done
die "Packaged service did not report the original identity"
