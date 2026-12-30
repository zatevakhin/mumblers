"""Exercise the scheduling controller with a private service instead of systemd."""
import os
from pathlib import Path
import shutil
import socket
import subprocess as sp
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from unittest.mock import patch
from managed_backup import backup
from scheduled_backup import scheduled, resume


def manual_checks(root, source, recipients):
    output = root / 'retry.age'
    with patch('os.fsync', side_effect=OSError('synthetic write failure')):
        try:
            backup(source, output, recipients)
        except OSError:
            assert not output.exists()
        else:
            raise AssertionError('failed write published')
    backup(source, output, recipients)
    original = output.read_bytes()
    try:
        backup(source, output, recipients)
    except FileExistsError:
        assert output.read_bytes() == original
    else:
        raise AssertionError('overwrote backup')

    # Withhold the end of real ciphertext so age is still running after extraction starts.
    parent = root / 'interrupted'
    parent.mkdir()
    foreign = parent / 'unrelated'
    foreign.mkdir()
    tool = Path(__file__).resolve().parents[1] / 'tools' / 'managed_backup.py'
    with sp.Popen([sys.executable, '-B', tool, 'restore', '/dev/stdin', parent / 'result',
                   root / 'external.key'], stdin=sp.PIPE, stderr=sp.DEVNULL) as proc:
        try:
            assert len(original) > 98304
            proc.stdin.write(original[:98304])
            proc.stdin.flush()
            until = time.monotonic() + 5
            while not any(parent.glob('*/service/mumblers.toml')):
                assert time.monotonic() < until and proc.poll() is None
                time.sleep(.02)
            children = Path(f'/proc/{proc.pid}/task/{proc.pid}/children').read_text().split()
            assert len(children) == 1
            proc.terminate()
            assert proc.wait(timeout=5) != 0
            assert not Path('/proc', children[0]).exists()
            assert list(parent.iterdir()) == [foreign]
        finally:
            if proc.poll() is None:
                proc.kill()


def fixture(daemon, root, port):
    os.umask(0o077)
    source = root / 'source'
    credentials = root / 'credentials'
    credentials.mkdir()
    manual_checks(root, source, root / 'recipients')
    (source / 'mumblers.toml').rename(credentials / 'config')
    (root / 'recipients').rename(credentials / 'recipients')
    destination = root / 'backups'
    destination.mkdir()
    marker = root / 'restart-required'
    child = None

    def control(action):
        nonlocal child
        if action == 'is-active':
            return 'active' if child and child.poll() is None else 'inactive'
        if action == 'stop':
            child.terminate()
            assert child.wait(timeout=5) == 0
            return
        assert action == 'start' and control('is-active') == 'inactive'
        shutil.copyfile(credentials / 'config', source / 'mumblers.toml')
        # Model a blocking Type=notify start job, not just successful exec.
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notify:
            address = str(root / 'notify')
            Path(address).unlink(missing_ok=True)
            notify.bind(address)
            notify.settimeout(.05)
            child = sp.Popen([daemon, 'serve'], cwd=source, env={'NOTIFY_SOCKET': address},
                             stdout=sp.DEVNULL, stderr=sp.DEVNULL)
            until = time.monotonic() + 5
            while time.monotonic() < until:
                try:
                    assert notify.recv(128) == b'READY=1'
                    return
                except TimeoutError:
                    if child.poll() is not None:
                        break
            raise RuntimeError('private daemon startup failed')

    def run(key='recipients'):
        scheduled(source, destination, credentials / key, marker, 2, control)

    try:
        control('start')
        for _ in range(3):
            run()
            assert control('is-active') == 'active' and not marker.exists()
        bundles = sorted(destination.glob('*.age'))
        assert len(bundles) == 2
        try:
            run('missing')
        except (ValueError, BrokenPipeError):
            pass
        else:
            raise AssertionError('missing recipients accepted')
        assert sorted(destination.glob('*.age')) == bundles and control('is-active') == 'active'
        # TCP can already listen when the final UDP bind fails.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as busy:
            def restart_failure(action):
                result = control(action)
                if action == 'stop':
                    busy.bind(('127.0.0.1', port))
                return result

            try:
                scheduled(source, destination, credentials / 'recipients', marker, 1, restart_failure)
            except RuntimeError as error:
                assert str(error) == 'private daemon startup failed'
            else:
                raise AssertionError('failed start accepted')
            assert child.returncode and marker.exists()
            assert sorted(destination.glob('*.age')) == bundles
        resume(marker, control)
        assert control('is-active') == 'active' and not marker.exists()
        control('stop')
        run()
        assert control('is-active') == 'inactive'
        shutil.copyfile(sorted(destination.glob('*.age'))[-1], root / 'scheduled.age')
    finally:
        if child and child.poll() is None:
            child.kill()
            child.wait()


if __name__ == '__main__':
    fixture(sys.argv[1], Path(sys.argv[2]), int(sys.argv[3]))
