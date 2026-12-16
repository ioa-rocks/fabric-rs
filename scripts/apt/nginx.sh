#!/usr/bin/env bash
# Install one static site on an existing nginx/Certbot host.
# Run as root with the public hostname and an unprivileged publisher account.
set -euo pipefail
umask 022
PATH=$PATH:/snap/bin
[[ $EUID == 0 && $# == 2 ]] || exit 2
host=$1 account=$2
[[ $host =~ ^[a-z0-9-]+(\.[a-z0-9-]+)+$ && $account =~ ^[a-z][-a-z0-9_]*$ ]]
[[ $(id -u "$account") != 0 ]]
site=/etc/nginx/sites-available/$host
enabled=/etc/nginx/sites-enabled/$host
base=/srv/fabric-apt
webroot=/var/www/fabric-apt-acme
cert=/etc/letsencrypt/live/$host
for item in "$site" "$enabled" "$base" "$webroot"; do
    [[ ! -e $item && ! -L $item ]] || { echo "Already exists: $item" >&2; exit 1; }
done
systemctl is-active --quiet nginx.service
nginx -t
if nginx -T 2>/dev/null | grep -E '^[[:space:]]*server_name ' | grep -F "$host"; then
    echo "Existing nginx site for $host" >&2
    exit 1
fi
install -d -m 0755 "$base" "$webroot"
# Only the release directory is writable by the publisher.
install -d -m 0755 -o "$account" "$base/releases"
rollback() {
    echo "Removing the new site after setup failure" >&2
    if [[ $(readlink "$enabled" || true) == "$site" ]]; then unlink "$enabled"; fi
    if [[ -f $site ]]; then unlink "$site"; fi
    rmdir "$base/releases" "$base" 2>/dev/null || true
    rmdir "$webroot/.well-known/acme-challenge" "$webroot/.well-known" "$webroot" 2>/dev/null || true
    nginx -t && systemctl reload nginx
}
trap rollback EXIT
cat >"$site" <<SITE
server {
    listen 80;
    listen [::]:80;
    server_name $host;
    location ^~ /.well-known/acme-challenge/ { root $webroot; }
    location / { return 301 https://$host\$request_uri; }
}
SITE
ln -s "$site" "$enabled"
nginx -t
systemctl reload nginx
certbot certonly --webroot -w "$webroot" --non-interactive --keep-until-expiring \
    --cert-name "$host" -d "$host" --deploy-hook '/usr/bin/systemctl reload nginx'
cat >>"$site" <<SITE
server {
    listen 443 ssl;
    listen [::]:443 ssl;
    server_name $host;
    ssl_certificate $cert/fullchain.pem;
    ssl_certificate_key $cert/privkey.pem;
    root $base/releases/current;
    autoindex off;
    location = / { default_type text/html; try_files /dists/install.html @archive; }
    location @archive { default_type text/plain; return 200 "Fabric APT archive\n"; }
    location = /fabric.gpg { try_files \$uri =404; }
    location /dists/ { add_header Cache-Control "no-cache"; try_files \$uri =404; }
    location /pool/ { try_files \$uri =404; }
    location / { return 404; }
}
SITE
nginx -t
systemctl reload nginx
for _ in {1..20}; do
    if curl --noproxy '*' --max-time 3 -fsS --resolve "$host:443:127.0.0.1" "https://$host/" 2>/dev/null |
        grep -qx 'Fabric APT archive'; then
        trap - EXIT
        echo "Ready to publish at https://$host/"
        exit 0
    fi
    sleep .5
done
echo "HTTPS self-check failed" >&2
exit 1
