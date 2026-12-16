#!/usr/bin/env bash
# Real OpenSSH over a container's private loopback. No host port, SSH
# configuration, service manager or persistent user state is involved.
set -euo pipefail
cd "$(dirname "$0")/../.."
image=${FABRIC_LAB_IMAGE:-alpine:latest}
docker image inspect "$image" >/dev/null
cargo build --locked
lab=$(mktemp -d)
name=fabric-ssh-${lab##*.}
cleanup() {
    if [[ ${success:-0} != 1 ]]; then docker logs "$name" 2>&1 | tail -24 || true; fi
    docker rm -f "$name" >/dev/null 2>&1 || true
    rm -rf "$lab"
}
trap cleanup EXIT
mkdir -p "$lab/server/bin" "$lab/client"
chmod 755 "$lab/server"
cp -L /usr/bin/{flock,mv} "$lab/server/bin/"
strip -o "$lab/server/fabric-rs" target/debug/fabric-rs
ssh-keygen -q -t ed25519 -N '' -f "$lab/server/host"
ssh-keygen -q -t ed25519 -N '' -f "$lab/client/key"
cp "$lab/client/key.pub" "$lab/server/authorized_keys"
chmod 644 "$lab/server/authorized_keys"
uid=$(id -u)
gid=$(id -g)
test "$uid" != 0
printf 'lab:x:%d:%d:Lab:/tmp/lab:/bin/bash\n' "$uid" "$gid" >"$lab/server/passwd"
cat >"$lab/server/sshd_config" <<'CONFIG'
ListenAddress 127.0.0.1
Port 2222
HostKey /lab/host
AuthorizedKeysFile /lab/authorized_keys
AuthenticationMethods publickey
PasswordAuthentication no
DisableForwarding yes
PermitTTY no
SetEnv PATH=/lab/bin:/usr/bin:/bin
PidFile /tmp/sshd.pid
CONFIG

# Supply the host's installed OpenSSH tools and their runtime to Alpine.
sshd=/usr/sbin/sshd
bins=("$sshd" /usr/lib/openssh/sshd-* /bin/bash)
mounts=()
for path in "${bins[@]}"; do mounts+=(-v "$(realpath "$path"):$path:ro"); done
while read -r path; do
    mounts+=(-v "$(realpath "$path"):$path:ro")
done < <(ldd "${bins[@]}" "$lab/server/bin/"* "$lab/server/fabric-rs" |
    awk '$2 == "=>" && $3 ~ /^\// {print $3} $1 ~ /^\// && $1 !~ /:$/ {print $1}' | sort -u)

docker run -d --name "$name" --network none --read-only --tmpfs /tmp:exec \
    --user "$uid:$gid" --cap-drop ALL --security-opt no-new-privileges \
    -e HOME=/tmp/lab -v "$lab/server:/lab:ro" -v "$lab/server/passwd:/etc/passwd:ro" \
    -v "$PWD/tests/interop/ssh/systemctl:/usr/bin/systemctl:ro" \
    -v "$PWD/tests/interop/ssh/supervise.sh:/supervise.sh:ro" \
    "${mounts[@]}" "$image" sh /supervise.sh >/dev/null
for _ in {1..80}; do
    if docker exec "$name" test -e /tmp/lab/ready; then break; fi
    test "$(docker inspect -f "{{.State.Running}}" "$name")" = true
    sleep 0.15
done
docker exec "$name" test -e /tmp/lab/ready

# Pass only an isolated client config to the real ssh executable.
printf 'lab %s\n' "$(cat "$lab/server/host.pub")" >"$lab/client/hosts"
cat >"$lab/client/config" <<CONFIG
Host lab
    User lab
    IdentityFile "$lab/client/key"
    IdentitiesOnly yes
    IdentityAgent none
    StrictHostKeyChecking yes
    UserKnownHostsFile "$lab/client/hosts"
    GlobalKnownHostsFile /dev/null
    ProxyCommand docker exec -i $name nc 127.0.0.1 2222
CONFIG
printf '#!/bin/sh\nexec "%s" -F "%s" "$@"\n' "$(command -v ssh)" "$lab/client/config" >"$lab/client/ssh"
chmod +x "$lab/client/ssh"
deploy() {
    PATH="$lab/client:$PATH" timeout 60 "$lab/server/fabric-rs" deploy "$@" lab
}
deploy --check
target=/tmp/lab/.local/bin/fabric-rs
original=$(docker exec "$name" sha256sum "$target")
docker exec "$name" touch /tmp/lab/fail
if deploy >"$lab/fail.log" 2>&1; then exit 1; fi
grep 'Restoring previous executable' "$lab/fail.log"
grep 'Healthy' "$lab/fail.log"
test "$(docker exec "$name" sha256sum "$target")" = "$original"
deploy
docker exec "$name" cmp "$target" /lab/fabric-rs
deploy --check
echo "OpenSSH inspection, failed restart, rollback, replacement and identity checks passed"
success=1
