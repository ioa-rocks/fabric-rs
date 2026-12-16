"""Run the bundled upgrade script locally with disposable SSH and manager stubs."""

import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
import time

SOURCE = Path(__file__).resolve().parents[2] / 'target/debug/fabric-rs'

# All input and command quoting cross the same shell boundary as on SSH.
SSH = """#!/bin/bash
set -eu
[[ ${@: -2:1} == lab ]]
if [[ -e $HOME/corrupt ]]; then
    printf truncated | sh -c "${!#}"
else
    exec sh -c "${!#}"
fi
"""

MANAGER = """#!/bin/bash
set -eu
[[ $1 == --user && $3 == fabric-rs.service ]]
case $2 in
    show) cat "$HOME/pid" ;;
    restart)
        if [[ -e $HOME/fail ]]; then
            unlink "$HOME/fail"
            exit 1
        fi
        touch "$HOME/restart"
        for i in {1..100}; do
            [[ -e $HOME/restart ]] || exit 0
            sleep 0.1
        done
        exit 1
        ;;
    *) exit 2 ;;
esac
"""


def exercise(home):
    target = home / '.local/bin/fabric-rs'
    target.parent.mkdir(parents=True)
    shutil.copy2(SOURCE, target)
    for name, body in [('ssh', SSH), ('systemctl', MANAGER)]:
        command = home / name
        command.write_text(body)
        command.chmod(0o755)
    env = dict(os.environ, HOME=str(home), PATH=f'{home}:{os.environ["PATH"]}')
    assert shutil.which('ssh', path=env['PATH']) == str(home / 'ssh')
    state = home / "operator's workspace"
    password = home / 'pass'
    password.write_text('only for the lab')
    subprocess.run([target, 'circle', 'init', '--name', 'lab', '--device', 'desk',
                    '--state', state, '--listen', '/ip4/127.0.0.1/tcp/0',
                    '--passphrase-file', password], env=env, check=True, timeout=20)
    pid = home / 'pid'
    restart = home / 'restart'

    def start():
        child = subprocess.Popen([target, 'up', '--state', state, '--no-tun'], env=env)
        pid.write_text(str(child.pid))
        for _ in range(100):
            if (state / 'store/control.sock').exists():
                return child
            time.sleep(0.05)
        child.kill()
        child.wait()
        raise AssertionError('service failed to start')

    def stop():
        daemon.terminate()
        try:
            assert daemon.wait(timeout=5) == 0
        except subprocess.TimeoutExpired:
            daemon.kill()
            daemon.wait()
            raise

    def deploy(*args, expect):
        nonlocal daemon
        with subprocess.Popen([SOURCE, 'deploy', *args, 'lab'], env=env, text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as job:
            try:
                end = time.monotonic() + 60
                while job.poll() is None:
                    if time.monotonic() > end:
                        raise TimeoutError('deployment hung')
                    if restart.exists():
                        stop()
                        daemon = start()
                        restart.unlink()
                    time.sleep(0.05)
                output = job.stdout.read()
                assert (job.returncode == 0) == (expect == 'Healthy' or expect == 'is running'), output
                assert expect in output, output
            finally:
                if job.poll() is None:
                    job.kill()

    daemon = start()
    try:
        initial, inode = daemon.pid, target.stat().st_ino
        pid.write_text(str(os.getpid()))
        deploy('--check', expect='does not use')
        pid.write_text(str(initial))
        deploy('--check', expect='is running')
        (home / 'corrupt').touch()
        deploy(expect='checksum mismatch')
        (home / 'corrupt').unlink()
        assert daemon.pid == initial and target.stat().st_ino == inode
        (home / 'fail').touch()
        deploy(expect='Restoring previous executable')
        assert daemon.pid != initial and target.stat().st_ino == inode
        previous = daemon.pid
        deploy(expect='Healthy')
        assert daemon.pid != previous and target.stat().st_ino != inode
        assert not list(target.parent.glob('.fabric-rs-upgrade.*'))
        print('Verified inspection, unexpected executable, failed upload, rollback and healthy restart')
    finally:
        stop()


if __name__ == '__main__':
    with TemporaryDirectory() as lab:
        exercise(Path(lab))
