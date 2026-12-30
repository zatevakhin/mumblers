"""Offline schema-1 bundles, Python 3.11+ and age. No plaintext archive on disk."""
import argparse
from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import tarfile
import tempfile
import tomllib


def paths(config):
    files = [Path('mumblers.toml'), Path(config['managed_directory']) / 'managed.redb',
             Path(config['certificate']), Path(config['private_key'])]
    if config.get('client_ca'):
        files.append(Path(config['client_ca']))
    if len(set(files)) != len(files) or any(p.is_absolute() or '..' in p.parts or not p.name for p in files):
        raise ValueError('bundle requires distinct relative service paths')
    return files


def private(path):
    if path.is_symlink() or path.stat().st_mode & 0o077:
        raise ValueError('private paths required')


@contextmanager
def age_process(args, **streams):
    with subprocess.Popen(['age', *args], stderr=subprocess.DEVNULL, **streams) as child:
        try:
            yield child
            child.wait()
        finally:
            # Never wait indefinitely for more input during error/signal unwinding.
            if child.poll() is None:
                child.kill()
                child.wait()


def backup(root, output, recipients):
    private(root)
    config = root / 'mumblers.toml'
    private(config)
    with config.open('rb') as src:
        files = paths(tomllib.load(src))
    for path in files:
        item = root / path
        if item.resolve() != root.resolve() / path or not stat.S_ISREG(item.stat().st_mode):
            raise ValueError('regular files only')
        private(item)
    if root.resolve() in output.resolve().parents:
        raise ValueError('store archive outside service directory')
    with (root / files[1]).open('rb') as db, tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        fcntl.flock(db, fcntl.LOCK_EX | fcntl.LOCK_NB)
        staged = Path(tmp) / 'bundle.age'
        with staged.open('xb') as ciphertext:
            with age_process(['-R', recipients], stdin=subprocess.PIPE, stdout=ciphertext) as age:
                with age.stdin, tarfile.open(fileobj=age.stdin, mode='w|') as archive:
                    for path in files:
                        archive.add(root / path, arcname=str(Path('schema-1') / path), recursive=False)
            if age.returncode:
                raise ValueError('encryption failed')
            os.fsync(ciphertext.fileno())
        os.link(staged, output)  # Atomic no-replace publication on the same filesystem.


def restore(bundle, dest, identity):
    private(identity)
    if dest.exists() or dest.is_symlink():
        raise ValueError('restore destination must not exist')
    with tempfile.TemporaryDirectory(prefix='.mumblers-restore-', dir=dest.parent) as tmp:
        stage = Path(tmp) / 'service'
        stage.mkdir(mode=0o700)
        with bundle.open('rb') as src, age_process(['-d', '-i', identity], stdin=src, stdout=subprocess.PIPE) as age:
            with age.stdout, tarfile.open(fileobj=age.stdout, mode='r|') as archive:
                expected = [Path('mumblers.toml')]
                for entry in archive:
                    if not expected or not entry.isreg():
                        raise ValueError('unexpected member')
                    path = expected.pop(0)
                    if entry.name != str(Path('schema-1') / path):
                        raise ValueError('unexpected path or schema')
                    target = stage / path
                    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                    with archive.extractfile(entry) as data, target.open('xb') as out:
                        shutil.copyfileobj(data, out)
                    if path == Path('mumblers.toml'):
                        with target.open('rb') as config:
                            expected = paths(tomllib.load(config))[1:]
                while age.stdout.read(65536):
                    pass  # Require age to authenticate the entire input before publication.
        if age.returncode or expected:
            raise ValueError('incomplete bundle')
        stage.rename(dest)


def main():
    os.umask(0o077)
    signals = (signal.SIGTERM, signal.SIGHUP, signal.SIGINT)

    def terminate(signum, _frame):
        for sig in signals:
            signal.signal(sig, signal.SIG_IGN)
        raise SystemExit(128 + signum)

    for sig in signals:
        signal.signal(sig, terminate)

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['backup', 'restore'])
    parser.add_argument('source', type=Path)
    parser.add_argument('destination', type=Path)
    parser.add_argument('key_file', type=Path, help='age recipient list for backup; external private identity for restore')
    args = parser.parse_args()
    operation = backup if args.action == 'backup' else restore
    try:
        operation(args.source, args.destination, args.key_file)
    except (OSError, ValueError, KeyError, TypeError, tarfile.TarError):
        raise SystemExit('managed bundle operation failed; check offline state, permissions, paths and key') from None


if __name__ == '__main__':
    main()
