#!/bin/sh
# A disposable user service manager. Each restart waits for a real daemon.
set -eu
mkdir -p "$HOME/.local/bin"
cd "$HOME"
target="$HOME/.local/bin/fabric-rs"
cp /lab/fabric-rs "$target"
# Distinguish the old executable from a successful replacement.
printf 'old' >>"$target"
printf 'disposable' >pass
state="$HOME/desk workspace"
"$target" circle init --state "$state" --name lab --device desk \
    --listen /ip4/127.0.0.1/tcp/0 --passphrase-file "$HOME/pass"
/usr/sbin/sshd -D -e -f /lab/sshd_config &
while true; do
    "$target" up --state "$state" --no-tun &
    pid=$!
    echo "$pid" >pid
    until "$target" status --state "$state" >/dev/null 2>&1; do
        kill -0 "$pid"
        sleep 0.1
    done
    rm -f restart
    touch ready
    while [ ! -e restart ]; do sleep 0.1; done
    kill -TERM "$pid"
    wait "$pid"
done
