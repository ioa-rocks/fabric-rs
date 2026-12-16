# Executed remotely by "fabric-rs deploy". Standard input is the binary.
set -euo pipefail
scope=$1
digest=$2
unit=fabric-rs.service
die() { echo "$*" >&2; exit 1; }
ctl=(systemctl)
as_user=()
case $scope in
    user)
        target=$HOME/.local/bin/fabric-rs
        ctl+=(--user)
        ;;
    system)
        ((EUID == 0)) || die "System upgrade requires an administrative account"
        target=/usr/local/bin/fabric-rs
        account=$(systemctl show "$unit" -p User --value)
        [[ -n $account && $(id -u "$account") != 0 ]] || die "Expected a non-root service user"
        as_user=(runuser -u "$account" --)
        ;;
    *) die "Unknown service scope" ;;
esac
[[ -f $target && -x $target && ! -L $target ]] || die "Missing native installation at $target"
# Lock the directory across atomic binary replacement. Never lock the
# executable inode, which changes halfway through the operation.
exec 9<"${target%/*}"
flock -n 9 || die "Another deployment is active"

pid() { "${ctl[@]}" show "$unit" -p MainPID --value </dev/null; }
running() {
    [[ $1 =~ ^[1-9][0-9]*$ && /proc/$1/exe -ef $target ]]
}
old=$(pid)
running "$old" || die "Running $unit does not use $target"
mapfile -d '' -t args <"/proc/$old/cmdline"
[[ ${args[1]:-} == up && ${args[2]:-} == --state && ${args[3]:-} == /* ]] ||
    die "Unexpected service arguments. Reinstall with the native installer."
state=${args[3]}
health() {
    "${as_user[@]}" "$target" status --state "$state" </dev/null |
        sed -n 's/^  "local": "\([[:alnum:]]*\)".*/\1/p'
}
peer=$(health)
[[ -n $peer ]] || die "Service did not report its identity"
echo "$unit is running as $peer (pid $old)"
if [[ $digest == check ]]; then exit 0; fi
[[ $digest =~ ^[a-f0-9]{64}$ ]] || die "Missing executable digest"

restart() {
    local previous=$1 current
    # A timeout supervisor can outlive systemctl. Keep the lock in this shell.
    timeout 45 "${ctl[@]}" restart "$unit" 9<&- </dev/null || return 1
    for _ in {1..30}; do
        current=$(pid) || return 1
        if [[ $current != "$previous" ]] && running "$current" &&
            [[ $(health 2>/dev/null) == "$peer" ]]; then
            echo "Healthy $peer (pid $current)"
            return 0
        fi
        sleep 0.5
    done
    return 1
}

stage=$(mktemp -d "${target%/*}/.fabric-rs-upgrade.XXXXXXXX")
rollback=0
finish() {
    local result=$?
    trap - EXIT HUP INT TERM
    if ((rollback)); then
        echo "Restoring previous executable" >&2
        mv -fT "$stage/previous" "$target" || die "Recovery copy at $stage/previous"
        restart 0 || die "Previous executable restored but restart failed. Inspect $unit"
    fi
    for file in "$stage/previous" "$stage/new"; do
        if [[ -e $file ]]; then unlink "$file"; fi
    done
    rmdir "$stage"
    exit "$result"
}
trap finish EXIT
trap 'exit 1' HUP INT TERM
cat >"$stage/new"
actual=$(sha256sum <"$stage/new")
[[ ${actual%% *} == "$digest" ]] || die "Upload checksum mismatch"
chmod 0755 "$stage/new"
[[ $(pid) == "$old" ]] && running "$old" || die "Service changed during upload"
ln "$target" "$stage/previous"
rollback=1
mv -fT "$stage/new" "$target"
restart "$old" || die "New executable failed the startup check"
rollback=0
