# Sourced by systemd.sh to build the private guest image.
: "${root:?run tests/interop/systemd.sh}"
[[ $root == "$lab/root" && -d $root/etc ]] || exit 1
mkdir -p "$root"/{root/.ssh,etc/ssh,usr/lib/openssh}
chmod 700 "$root/root" "$root/root/.ssh"
for tool in /usr/sbin/sshd /usr/bin/ssh /usr/lib/openssh/sshd-*; do
    copy_bin "$tool" "$tool"
done
ssh-keygen -q -t ed25519 -N '' -f "$root/etc/ssh/host"
ssh-keygen -q -t ed25519 -N '' -f "$root/root/.ssh/id_ed25519"
mv "$root/root/.ssh/id_ed25519.pub" "$root/root/.ssh/authorized_keys"
printf '127.0.0.1 %s\n' "$(cat "$root/etc/ssh/host.pub")" >"$root/root/.ssh/known_hosts"
cat >"$root/etc/ssh/sshd_config" <<'SSHD'
ListenAddress 127.0.0.1
HostKey /etc/ssh/host
AuthenticationMethods publickey
PermitRootLogin prohibit-password
PasswordAuthentication no
DisableForwarding yes
PermitTTY no
SetEnv PATH=/usr/bin:/bin:/usr/sbin
SSHD
cat >"$root/etc/ssh/ssh_config" <<'SSH'
Host 127.0.0.1
    User root
    StrictHostKeyChecking yes
    IdentityAgent none
    IdentitiesOnly yes
SSH
