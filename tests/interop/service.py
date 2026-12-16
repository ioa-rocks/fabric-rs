"""Plan both units and install only into a temporary HOME with a stub manager."""

import json
import os
from pathlib import Path
import pwd
import subprocess
from tempfile import TemporaryDirectory
import time

REPO = Path(__file__).resolve().parents[2]
INSTALLER = REPO / 'scripts/install-systemd.sh'
SOURCE = REPO / 'target/debug/fabric-rs'


def exercise(home):
    state = home / 'native %i $test'
    password = home / 'pass'
    password.write_text('only for the lab')
    fake = home / 'commands'
    fake.mkdir()
    manager = fake / 'systemctl'
    manager.write_text('#!/bin/sh\necho "$*" >> "$HOME/calls"\n')
    manager.chmod(0o755)
    env = dict(os.environ, HOME=str(home), XDG_CONFIG_HOME=str(home / '.config'),
               PATH=f'{fake}:{os.environ["PATH"]}')
    user = pwd.getpwuid(os.getuid()).pw_name
    install = [INSTALLER, '-b', SOURCE, '-s', state]
    system = [*install, '--print', '--system', '-u', user]
    service = 'fabric-rs.service'
    target = home / '.local/bin/fabric-rs'
    unit = home / '.config/systemd/user' / service

    def run(*args, ok=True):
        proc = subprocess.run(args, env=env, text=True, capture_output=True, timeout=20)
        assert (proc.returncode == 0) == ok, (args, proc.stdout, proc.stderr)
        return proc.stdout

    run(SOURCE, 'circle', 'init', '--name', 'lab', '--device', 'desk', '--state', state,
        '--listen', '/ip4/127.0.0.1/tcp/0', '--passphrase-file', password)
    run(SOURCE, 'circle', 'init', '--name', 'friends', '--in-circle', 'second', '--state', state,
        '--device', 'desk', '--listen', '/ip4/127.0.0.1/tcp/0', '--passphrase-file', password)
    second = [SOURCE, 'config', '--state', state, '--in-circle', 'second']
    run(*second, 'set', '--tun', 'on', ok=False)
    run(*second, 'set', '--tun', 'on', '--network', '100.65.0.1/24', ok=False)
    run(*second, 'set', '--dns-suffix', 'fabric', ok=False)
    run(*second, 'set', '--tun', 'on', '--network', '100.65.0.0/24')
    assert json.loads(run(*second, 'show'))['participation']['tun_slot'] == 1
    run(*second, 'set', '--tun', 'off')
    # Adding a label that sorts earlier must not reuse a disabled link's slot.
    run(SOURCE, 'circle', 'init', '--name', 'labnet', '--in-circle', 'labnet', '--state', state,
        '--subnet', '100.66.0.0/24', '--device', 'desk', '--listen', '/ip4/127.0.0.1/tcp/0',
        '--passphrase-file', password)
    labnet = [SOURCE, 'config', '--state', state, '--in-circle', 'labnet']
    run(*labnet, 'set', '--tun', 'on', '--network', '100.66.0.0/24')
    assert json.loads(run(*labnet, 'show'))['participation']['tun_slot'] == 2
    run(*second, 'set', '--tun', 'on')
    assert json.loads(run(*second, 'show'))['participation']['tun_slot'] == 1
    view = run(*install, '--print')
    assert '--no-tun' in view and '%%i $test' in view and 'Capabilities=' not in view
    assert not (state / 'store').exists() and not target.exists()
    run(*system, '-w', 'relative', ok=False)
    run(*system, '-w', '/path\nUser=root', ok=False)
    stores = [state / 'store', state / 'circles/second/store']
    assert all(not path.exists() for path in stores)
    run(*install)
    assert all(path.is_dir() and path.stat().st_mode & 0o777 == 0o700 for path in stores)
    assert unit.read_text() == view and target.stat().st_mode & 0o111
    assert (home / 'calls').read_text().splitlines() == [
        '--user daemon-reload', '--user enable fabric-rs.service',
        '--user restart fabric-rs.service', '--user is-active --quiet fabric-rs.service']
    run('systemd-analyze', 'verify', unit)

    # Exercise the installed build with the same flags as the generated user service.
    daemon = subprocess.Popen([target, 'up', '--state', state, '--no-tun'], env=env)
    try:
        for _ in range(100):
            if (state / 'store/control.sock').exists():
                break
            assert daemon.poll() is None
            time.sleep(0.05)
        run(target, 'status', '--state', state)
        run(target, 'status', '--state', state, '--in-circle', 'second')
        bucket = [target, 'bucket', '--state', state, '--passphrase-file', password]
        root, folder, view_dir = home / 'disk', home / 'work', home / 'mnt'
        folder.mkdir()
        view_dir.mkdir()
        for name in ('docs', 'photos'):
            run(*bucket, 'create', name)
        run(*bucket, 'place', 'docs', 'folder', folder)
        run(*bucket, 'place', 'photos', 'full', '--at', root)
        proposed = run(*system, '-w', home / 'new location')
        for path in (root, folder, home / 'new location'):
            assert f'BindPaths="-{path}"' in proposed, proposed
        assert 'AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE' in proposed
        assert '/circles/second/node' in proposed and '/circles/second/store' in proposed
        assert 'ProtectSystem=strict' in proposed and 'BindReadOnlyPaths=' in proposed
        assert 'AmbientCapabilities=' not in run(*system, '--no-tun')
        preview = home / service
        preview.write_text(proposed.replace('/usr/local/bin/fabric-rs', str(target)))
        run('systemd-analyze', 'verify', preview)
        run(*bucket, 'mount', 'photos', view_dir)
        try:
            assert os.path.ismount(view_dir)
            run(*system, ok=False)
            assert 'ProtectSystem=' not in run(*system, '--allow-mounts')
        finally:
            run(*bucket, 'unmount', view_dir)
        run(*system)
        assert not os.path.ismount(view_dir)
        run(target, 'config', '--state', state, 'set', '--vault-default', 'deny')
        restricted = run(*system)
        for path in (root, folder):
            assert f'BindPaths="-{path}"' not in restricted, restricted
    finally:
        daemon.terminate()
        try:
            daemon.wait(timeout=5)
        except subprocess.TimeoutExpired:
            daemon.kill()
            daemon.wait()
    assert daemon.returncode == 0
    print('Verified both units, private install, live paths, sandbox rules and FUSE refusal')


if __name__ == '__main__':
    with TemporaryDirectory() as temp:
        exercise(Path(temp))
