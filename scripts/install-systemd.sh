#!/usr/bin/env bash
# Install the native Rust node without touching the Go service or its files.
set -euo pipefail
shopt -s inherit_errexit

usage() {
    cat <<'HELP'
Usage: scripts/install-systemd.sh -s WORKSPACE [-b BINARY] [--print]
       scripts/install-systemd.sh --system -u USER -s WORKSPACE [-b BINARY | --package]
                                  [--no-tun] [--allow-mounts] [-w DIR]... [--print]

Default to a user service with no TUN. The system service uses a sandbox
and runs as USER. Use --allow-mounts to run it without the sandbox for FUSE.
Use -w for additional writable directories in the sandbox.
--package uses /usr/bin/fabric-rs in place for APT system installations.
--print emits the proposed unit without installing or starting anything.
HELP
}

die() { echo "$*" >&2; exit 1; }

# Unit specifiers expand even inside quotes. Disable variable expansion
# separately on ExecStart with the systemd ':' prefix.
unit_path() {
    local path=$1
    [[ $path == /* && $path != / && $path != *[[:cntrl:]]* && $path != *[\":\\]* ]] ||
        die "Unsupported systemd path: $path"
    printf '"%s%s"' "${2:-}" "${path//%/%%}"
}

system=0 preview=0 tun=1 mounts=0 package=0
account= state=
binary=
extra=()
while (($#)); do
    case $1 in
        --system) system=1 ;;
        --package) package=1 ;;
        --print) preview=1 ;;
        --no-tun) tun=0 ;;
        --allow-mounts) mounts=1 ;;
        -s) shift; state=${1:?missing workspace} ;;
        -u) shift; account=${1:?missing account} ;;
        -b) shift; binary=${1:?missing binary} ;;
        -w) shift; extra+=("${1:?missing directory}") ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; exit 2 ;;
    esac
    shift
done
[[ -n $state ]] || die "Choose a native workspace with -s"
if ((package)); then
    ((system)) && [[ -z $binary ]] || die "--package needs --system and cannot use -b"
    binary=/usr/bin/fabric-rs
else
    binary=${binary:-target/release/fabric-rs}
fi
[[ -x $binary && -f $binary ]] || die "Build fabric-rs or specify an executable with -b"
binary=$(realpath -- "$binary")
service=fabric-rs.service
as_user=()
ctl=(systemctl)
if ((system)); then
    [[ $account =~ ^[a-zA-Z_][a-zA-Z0-9_.-]*$ ]] || die "Choose a service account with -u"
    uid=$(id -u "$account")
    ((uid != 0)) || die "Choose an unprivileged service account"
    if ((EUID == 0)); then
        as_user=(runuser -u "$account" --)
    elif ((!preview || EUID != uid)); then
        die "System installation requires root. Preview your own unit with --print."
    fi
    target=/usr/local/bin/fabric-rs
    if ((package)); then target=/usr/bin/fabric-rs; fi
    units=/etc/systemd/system
    wanted=multi-user.target
else
    [[ -z $account ]] || die "-u requires --system"
    ((EUID != 0)) || die "Run the user installer as the service user"
    target=$HOME/.local/bin/fabric-rs
    units=${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user
    wanted=default.target
    ctl+=(--user)
    tun=0
fi
if ((!system || mounts)); then
    (("${#extra[@]}" == 0)) || die "-w requires a sandboxed system service"
fi
state=$("${as_user[@]}" realpath -e -- "$state")
paths=$("${as_user[@]}" "$binary" up --state "$state" --paths)
sandbox() {
    local kind path input=0 store=0 item
    echo ProtectSystem=strict
    echo ProtectHome=tmpfs
    echo NoNewPrivileges=true
    echo PrivateTmp=true
    while IFS=$'\t' read -r kind path; do
        case "$kind" in
            input) input=1; item=$(unit_path "$path"); echo "BindReadOnlyPaths=$item" ;;
            state) store=1; item=$(unit_path "$path"); echo "BindPaths=$item" ;;
            folder|root) item=$(unit_path "$path" -); echo "BindPaths=$item" ;;
            mount) die "Declared FUSE mount $path requires --allow-mounts or a user service" ;;
            *) die "Unknown service path kind $kind" ;;
        esac
    done <<<"$paths"
    ((input && store)) || die "Missing native service paths"
    for path in "${extra[@]}"; do
        item=$(unit_path "$path" -)
        echo "BindPaths=$item"
    done
}

exe=$(unit_path "$target")
workspace=$(unit_path "$state")
settings=
if ((system && !mounts)); then settings=$(sandbox); fi
unit() {
    echo '[Unit]'
    echo 'Description=Rust Fabric node'
    if ((system)); then
        echo Wants=network-online.target
        echo After=network-online.target
    fi
    echo '[Service]'
    echo Type=exec
    echo UMask=0077
    if ((system)); then
        echo "User=$account"
        caps=
        if ((tun)); then
            caps='CAP_NET_ADMIN CAP_NET_BIND_SERVICE'
            echo "AmbientCapabilities=$caps"
        fi
        if ((!mounts)); then
            echo "CapabilityBoundingSet=$caps"
            echo "$settings"
        fi
    fi
    flags=
    if ((!tun)); then flags=' --no-tun'; fi
    echo "ExecStart=:$exe up --state $workspace$flags"
    echo Restart=on-failure
    echo RestartSec=5
    echo '[Install]'
    echo "WantedBy=$wanted"
}

if ((preview)); then unit; exit 0; fi
# systemd sets up the mount namespace before the daemon can create
# missing stores. Prepare every enabled circle as the service account.
while IFS=$'\t' read -r kind path; do
    if [[ $kind == state ]]; then
        "${as_user[@]}" mkdir -m 0700 -p -- "$path"
    fi
done <<<"$paths"
mkdir -p -- "${target%/*}" "$units"
stage=
unit_file=
trap 'rm -f -- "$stage" "$unit_file"' EXIT
unit_file=$(mktemp "$units/.fabric-rs.XXXXXXXX")
unit >"$unit_file"
chmod 0644 "$unit_file"
if ((!package)); then
    stage=$(mktemp "${target%/*}/.fabric-rs.XXXXXXXX")
    install -m 0755 -- "$binary" "$stage"
    mv -fT -- "$stage" "$target"
fi
mv -fT -- "$unit_file" "$units/$service"
"${ctl[@]}" daemon-reload
"${ctl[@]}" enable "$service"
"${ctl[@]}" restart "$service"
"${ctl[@]}" is-active --quiet "$service"
echo "Installed $units/$service using $target"
