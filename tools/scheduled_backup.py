"""Systemd-only orchestration for stopped, encrypted mumblersd backups."""
import argparse
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time

from managed_backup import backup, private


def systemctl(action):
    return subprocess.run(['systemctl', action, 'mumblersd.service'], check=action != 'is-active',
                          stdout=subprocess.PIPE, text=True, timeout=90).stdout.strip()


def resume(marker, control=systemctl):
    if marker.exists():
        # The Type=notify start job waits for READY=1. Also catch an immediate exit.
        control('start')
        if control('is-active') != 'active':
            raise RuntimeError('daemon did not resume')
        marker.unlink()


def scheduled(root, destination, recipients, marker, keep, control=systemctl):
    if not 1 <= keep <= 365:
        raise ValueError('invalid retention')
    private(destination)
    if marker.exists():
        raise RuntimeError('previous restart pending')
    state = control('is-active')
    if state not in ('active', 'inactive'):
        raise RuntimeError('service not in a stable state')
    with tempfile.TemporaryDirectory(dir=destination) as tmp:
        encrypted = Path(tmp) / 'bundle.age'
        try:
            if state == 'active':
                marker.touch(exist_ok=False)
                control('stop')
            backup(root, encrypted, recipients)
        finally:
            resume(marker, control)
        # Never publish a partial file or prune after an unsuccessful backup.
        os.link(encrypted, destination / f'mumblers-{time.time_ns():020d}.age')
    bundles = sorted(p for p in destination.iterdir()
                     if re.fullmatch(r'mumblers-[0-9]{20}\.age', p.name) and not p.is_symlink() and p.is_file())
    for old in bundles[:-keep]:
        old.unlink()


if __name__ == '__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--resume', action='store_true')
    parser.add_argument('--keep', type=int, default=7)
    args = parser.parse_args()
    marker = Path(os.environ['RUNTIME_DIRECTORY']) / 'restart-required'
    try:
        if args.resume:
            resume(marker)
        else:
            scheduled(Path('/var/lib/mumblersd').resolve(strict=True), Path(os.environ['STATE_DIRECTORY']),
                      Path(os.environ['CREDENTIALS_DIRECTORY']) / 'recipients', marker, args.keep)
    except Exception:
        raise SystemExit('mumblersd backup or recovery failed; check unit status') from None
