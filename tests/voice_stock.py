"""Run from repo root: nix develop -c nix shell nixpkgs#murmur nixpkgs#mumble nixpkgs#pulseaudio -c python3 tests/voice_stock.py

Build before entering a private Linux network namespace. The namespace has only
loopback; no desktop session, default audio devices or user profiles are reused.
Requires Linux user/network namespaces, ip, OpenSSL, Python 3.11+, PulseAudio
and the exact 1.5.939 client/server. Default: five-second clean controls.
--loss runs seconds 295 through 320, including the original 15 s loss window.
--exercise continues on the same connections for ten seconds; --long drives
the 30-minute schedule after both clean gates. Neither is task 1.12 acceptance.
Set VOICE_EVIDENCE to a fresh private directory directly under /tmp or /dev/shm for retained evidence.
"""
import contextlib
import hashlib
import json
import multiprocessing
import os
from pathlib import Path
import shutil
import socket
import signal
import subprocess as sp
import sqlite3
import sys
import tempfile
import time


FIXTURES = {
    'Alice': '65e6d99c1a7508eaecb91e46c48f661373ace38a1c1eaf3abe48ea5a95750349',
    'Bob': 'f695f337801ba51a4abc7aa104923241b942c099832ce244ef90d3af5704da11',
    'Tcp': 'ab4cd7ace706e81177e6e6073bcb4ad9dff564c8e8bd380981c033e4fb7b8214',
    'Udp': 'e4bdd19ae255f1c2f0c7ea7a8c60d986548f32535da980a85819b2cbb829cd3e',
}


def build(mode):
    if mode == '--long' and 'VOICE_EVIDENCE' not in os.environ:
        raise RuntimeError('set VOICE_EVIDENCE to an empty private directory directly under /tmp or /dev/shm')
    messages = sp.check_output(['cargo', 'test', '--locked', '--features', 'audio',
                                '--test', 'interop_voice', '--no-run', '--message-format=json'])
    binary, = [item['executable'] for item in map(json.loads, messages.splitlines())
               if item.get('executable') and item['target']['name'] == 'interop_voice']
    if 'VOICE_EVIDENCE' in os.environ:
        root = Path(os.environ['VOICE_EVIDENCE']).resolve(strict=True)
        if root.parent not in (Path('/tmp'), Path('/dev/shm')) or root.stat().st_mode & 0o077 or any(root.iterdir()):
            raise RuntimeError('requires fresh private directory directly under /tmp or /dev/shm')
        os.environ['VOICE_EVIDENCE'] = str(root)
        with (root / 'build.txt').open('x') as out:
            for args in [['git', 'rev-parse', 'HEAD'], ['git', 'status', '-sb'], ['rustc', '-Vv'],
                         ['cargo', '-V'], ['pulseaudio', '--version'], ['sha256sum', binary, 'Cargo.lock', 'flake.lock']]:
                sp.run(args, stdout=out, check=True)
            for tool in ('mumble', 'mumble-server', 'pacat'):
                print(tool, Path(shutil.which(tool)).resolve().parent.parent.name, file=out)
            print('profile', mode, 'seed 45942 mono 48000 s16le', file=out)
    os.execvp('unshare', ['unshare', '--map-current-user', '--net', '--keep-caps',
                          'sh', '-ec', 'ip link set lo up; exec "$@"', 'sh',
                          sys.executable, __file__, binary, mode])


@contextlib.contextmanager
def child(args, **kwargs):
    proc = sp.Popen(args, **kwargs)
    print('child', Path(args[0]).name, proc.pid, flush=True)
    try:
        yield proc
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except sp.TimeoutExpired:
            proc.kill()
            proc.wait()
        print('reaped', proc.pid, proc.returncode, flush=True)


def identity(env, name):
    sp.run(['openssl', 'req', '-new', '-x509', '-nodes', '-newkey', 'rsa:2048',
            '-days', '30', '-subj', f'/CN={name}', '-addext', 'subjectAltName=IP:127.0.0.1',
            '-keyout', name + '.key', '-out', name + '.crt'], env=env, check=True, stderr=sp.DEVNULL)


@contextlib.contextmanager
def murmur(root, env, port):
    with child(['mumble-server', '-fg', '-ini', root + '/server.ini'], env=env,
               stdout=sp.DEVNULL, stderr=sp.DEVNULL) as server:
        deadline = time.monotonic() + 8
        while True:
            if server.poll() is not None or time.monotonic() > deadline:
                raise RuntimeError('isolated Murmur did not start')
            try:
                socket.create_connection(('127.0.0.1', port), timeout=.2).close()
                break
            except ConnectionRefusedError:
                time.sleep(.05)
        yield


@contextlib.contextmanager
def desktop(port, root, env, name):
    room = "" if name == "Bob" else "Mixed"
    env = dict(env, HOME=root, XDG_RUNTIME_DIR=root, PULSE_SERVER='unix:' + root + '/pulse.sock',
               PULSE_SOURCE='mic', PULSE_SINK='playback',
               SSL_CERT_FILE=env['HOME'] + '/server.crt')
    version = sp.check_output(['mumble', '--version'], env=env, stderr=sp.STDOUT)
    if b'1.5.939' not in version:
        raise RuntimeError('requires stock Mumble 1.5.939')
    print('Mumble 1.5.939', flush=True)
    identity(env, 'Bob')
    sp.run(['openssl', 'pkcs12', '-export', '-inkey', 'Bob.key', '-in', 'Bob.crt',
            '-out', 'MumbleAutomaticCertificateBackup.p12', '-passout', 'pass:'], env=env, check=True)
    settings = {'settings_version': 1, 'misc': {'audio_wizard_has_been_shown': True},
                'update': {'check_for_updates': False},
                'network': {'restrict_to_tcp': name == 'Tcp'},
                'audio': {'input_system': 'PulseAudio', 'output_system': 'PulseAudio',
                          'transmit_mode': 'Continuous', 'noise_cancel_mode': 'Off',
                          'echo_cancel_mode': 'Disabled'},
                'audio_backend': {'pulseaudio_input': 'mic', 'pulseaudio_output': 'playback'}}
    # Pin only this run's public certificate in a fresh stock client profile.
    cert = sp.check_output(['openssl', 'x509', '-in', env['SSL_CERT_FILE'], '-outform', 'DER'], env=env)
    settings['misc']['database_location'] = root + '/bob.sqlite'
    with contextlib.closing(sqlite3.connect('bob.sqlite')) as db:
        db.execute('CREATE TABLE cert(hostname TEXT, port INTEGER, digest TEXT)')
        db.execute('INSERT INTO cert VALUES(?,?,?)', ('127.0.0.1', port, hashlib.sha1(cert).hexdigest()))
        db.commit()
    Path('settings.json').write_text(json.dumps(settings))
    pulse = ['pulseaudio', '-n', '--exit-idle-time=-1', '--daemonize=no',
             '-L', f'module-native-protocol-unix socket={root}/pulse.sock auth-anonymous=1']
    pulse.extend(['-L', f'module-pipe-source source_name=mic file={root}/in.fifo format=s16le rate=48000 channels=1',
                  '-L', 'module-null-sink sink_name=playback rate=48000 channels=1'])
    with contextlib.ExitStack() as stack:
        def launch(cmd, **kwargs):
            return stack.enter_context(child(cmd, env=env, **kwargs))
        pa = launch(pulse + ['--disable-shm', '--use-pid-file=no'], stderr=sp.DEVNULL)
        until = time.monotonic() + 5
        while not Path('pulse.sock').exists():
            if pa.poll() is not None or time.monotonic() > until:
                raise RuntimeError('private PulseAudio unavailable')
            time.sleep(.02)
        sp.run(['pactl', 'info'], env=env, check=True, stdout=sp.DEVNULL, timeout=3)
        bob = launch(['mumble', '-m', '-c', root + '/settings.json', '--default-certificate-dir', root,
                      f'mumble://{name}@127.0.0.1:{port}/{room}?version=1.5.939'], stderr=sp.DEVNULL)
        mic = stack.enter_context(open('in.fifo', 'wb', buffering=0))
        def record(filename):
            # Append keeps the live recorder at EOF when we discard pre-roll.
            output = stack.enter_context(open(Path(root) / filename, 'ab' if filename == 'output.raw' else 'wb'))
            return launch(['pacat', '--raw', '--rate=48000', '--channels=1', '--format=s16le',
                           '--latency-msec=20', '-r', '-d', 'playback.monitor'], stdout=output)

        yield (mic, record, bob), (bob, pa, env)


def wait_for_sound(audio, records, test, until):
    baseline = {}
    print('sound check', time.time_ns(), time.monotonic_ns(), flush=True)
    pending = {}
    while True:
        for name, (app, pa, env) in audio.items():
            recorder = records[name]
            for role, proc in [('test', test), ('PulseAudio', pa), ('desktop', app), ('recorder', recorder)]:
                if proc.poll() is not None:
                    raise RuntimeError(f'{name} {role} exited ({proc.returncode}) at {time.monotonic_ns()}')
            # One snapshot from this desktop's private server, including both stream lists.
            try:
                info = json.loads(sp.check_output(['pactl', '-f', 'json', 'list'], env=env,
                                                  timeout=max(0, until - time.monotonic())))
            except sp.TimeoutExpired as exc:
                raise RuntimeError(f'{name} sound check timeout at {time.monotonic_ns()}: {pending}') from exc
            except sp.CalledProcessError as exc:
                raise RuntimeError(f'{name} sound check: pactl failed at {time.monotonic_ns()}') from exc

            def routed(kind, device, target, proc):
                indices = {d['index'] for d in info[device + 's'] if d['name'] == target}
                return any(s[device] in indices and
                           str(s['properties'].get('application.process.id')) == str(proc.pid)
                           for s in info[kind])

            size = (Path(env['HOME']) / 'output.raw').stat().st_size
            if not routed('sink_inputs', 'sink', 'playback', app):
                pending[name] = 'desktop not on playback'
            elif not routed('source_outputs', 'source', 'playback.monitor', recorder):
                pending[name] = 'recorder not on playback.monitor'
            else:
                if size <= baseline.get(name, size):
                    pending[name] = f'recorder stalled at {size} bytes'
                else:
                    pending.pop(name, None)
                baseline[name] = size
                continue
            baseline.pop(name, None)
        if not pending:
            print('sound ready', time.time_ns(), time.monotonic_ns(), baseline, flush=True)
            return
        time.sleep(min(.04, max(0, until - time.monotonic())))
        if time.monotonic() >= until:
            raise RuntimeError(f'sound check timeout at {time.monotonic_ns()}: {pending}')


def feed(clients, inputs, frames, start=None):
    if start is None:
        start = time.monotonic()
    for i in range(frames):
        for name, (mic, _, client) in clients.items():
            if client.poll() is not None:
                raise RuntimeError(f'{name} lost')
            frame = inputs.get(name, b'')[i*1920:(i+1)*1920] or bytes(1920)
            if mic.write(frame) != 1920:
                raise RuntimeError('short microphone write')
        if Path('begin').exists():
            print('feed', time.monotonic_ns(), 'due_ns', int((start + i * .02) * 1e9), flush=True)
        time.sleep(max(0, start + (i + 1) * .02 - time.monotonic()))


def schedule(clients, test, barrier, seconds):
    until = time.monotonic() + 15
    while not Path('armed').exists():
        if test.poll() is not None or time.monotonic() > until:
            raise RuntimeError('clean gate failed')
        time.sleep(.01)
    barrier.wait(timeout=15)
    print('begin', time.time_ns(), time.monotonic_ns(), flush=True)
    Path('begin').touch()
    start = time.monotonic()
    records = [record('scheduled.raw') for _, record, _ in clients.values()]
    for block in range(seconds // 5):
        if test.poll() is not None or any(rec.poll() is not None for rec in records):
            raise RuntimeError('scheduled endpoint stopped')
        inputs = {name: Path(f'{name}-{block}.pcm').read_bytes() for name in clients}
        if any(len(pcm) != 480000 for pcm in inputs.values()):
            raise RuntimeError('incomplete source block')
        feed(clients, inputs, 250, start + block * 5)
    feed(clients, {}, 30)
    print('end', time.time_ns(), time.monotonic_ns(), flush=True)


def call(root, env, test, barrier, seconds):
    ports = dict(row.split() for row in Path('ready').read_text().splitlines())
    names = ['Bob'] if env['VOICE_PATH'] == 'A' else ['Bob', 'Tcp', 'Udp']
    with contextlib.ExitStack() as stack:
        clients, audio = {}, {}
        for name in names:
            folder = Path(root) / name
            folder.mkdir(mode=0o700)
            with contextlib.chdir(folder):
                clients[name], audio[name] = stack.enter_context(desktop(int(ports[name]), str(folder), env, name))
        time.sleep(1)
        # Prime the stock encoders, then let startup audio drain before
        # continuous warm-up. Never reuse a warm-up marker for scoring.
        feed(clients, {}, 50)
        time.sleep(6)
        records = {name: record('output.raw') for name, (_, record, _) in clients.items()}
        feed(clients, {}, 150)
        feed(clients, {name: Path(name + '.warm').read_bytes() for name in names}, 50)
        # Rust can send as soon as it sees settled. Keep the same recorders
        # attached across that boundary; never trim after releasing the sender.
        wait_for_sound(audio, records, test, time.monotonic() + 4)
        for name in names:
            os.truncate(Path(name) / 'output.raw', 0)
        Path('settled').touch()
        until = time.monotonic() + 6
        while not Path('go').exists():
            if time.monotonic() > until:
                raise RuntimeError('stock clients not ready')
            time.sleep(.002)
        inputs = {name: Path(name + '.raw').read_bytes() for name in names}
        feed(clients, inputs, 280)
        if any(record.poll() is not None for record in records.values()):
            raise RuntimeError('sink lost')
        for recorder in records.values():
            recorder.terminate()
            recorder.wait(timeout=3)
        for name in ['Alice'] + names:
            digest = hashlib.sha256(Path(name + '.raw').read_bytes()).hexdigest()
            if digest != FIXTURES[name]:
                raise RuntimeError(f'{name} fixture changed: {digest}')
            print(name, digest, flush=True)

        Path('done').touch()
        if seconds:
            schedule(clients, test, barrier, seconds)
        if test.wait(timeout=15):
            raise RuntimeError('stock decoded control failed')


def run(binary, root, path, mode, barrier):
    if socket.if_nameindex() != [(1, 'lo')]:
        raise RuntimeError('requires private loopback')
    os.chdir(root)
    env = dict(PATH=os.environ['PATH'], HOME=root, XDG_RUNTIME_DIR=root, TMPDIR=root,
               QT_QPA_PLATFORM='offscreen', DBUS_SESSION_BUS_ADDRESS='disabled:')
    env['VOICE_PATH'] = path
    if 'VOICE_EVIDENCE' in os.environ:
        env['VOICE_EVIDENCE'] = str(Path(os.environ['VOICE_EVIDENCE']) / path)
    print('Path', path, flush=True)
    with contextlib.ExitStack() as stack:
        if path == 'A':
            version = sp.check_output(['mumble-server', '--version'], env=env, stderr=sp.STDOUT).strip()
            if version != b'Mumble server version 1.5.939':
                raise RuntimeError('requires Murmur 1.5.939')
            print(version.decode(), flush=True)
            with socket.socket() as sock:
                sock.bind(('127.0.0.1', 0))
                port = sock.getsockname()[1]
            identity(env, 'server')
            Path('server.ini').write_text(f'sslCert={root}/server.crt\nsslKey={root}/server.key\n'
                                          f'host=127.0.0.1\nport={port}\ndatabase={root}/scratch.sqlite\n'
                                          'bonjour=false\nice=\nlogfile=\nbandwidth=128000\n')
            # Initialize a new disposable schema and provision just the unlinked room.
            with murmur(root, env, port):
                pass
            with contextlib.closing(sqlite3.connect('scratch.sqlite')) as db:
                db.execute("INSERT INTO channels(server_id,channel_id,parent_id,name) VALUES(1,1,0,'Isolated')")
                db.commit()
            stack.enter_context(murmur(root, env, port))
            env['VOICE_MURMUR_PORT'] = str(port)
        name, seconds = {'clean': ('stock_desktop_clean', 0),
                         '--exercise': ('stock_schedule_smoke', 10),
                         '--handover': ('stock_handover_preflight', 75),
                         '--loss': ('stock_loss_window', 25),
                         '--long': ('long_two_way_audio_recovers', 1800)}[mode]
        rust_log = (stack.enter_context((Path(env['VOICE_EVIDENCE']) / 'rust.log').open('x'))
                    if 'VOICE_EVIDENCE' in env else None)
        with child([binary, '--ignored', '--exact', name, '--nocapture'], env=env,
                   stdout=rust_log, stderr=sp.STDOUT) as test:
            until = time.monotonic() + 10
            while not Path('ready').exists():
                if test.poll() is not None or time.monotonic() > until:
                    raise RuntimeError('Rust preflight failed')
                time.sleep(.01)
            call(root, env, test, barrier, seconds)


def isolated(binary, path, mode, barrier):
    def expired(*_):
        raise TimeoutError('fixture time limit')

    signal.signal(signal.SIGALRM, expired)
    signal.alarm(2040 if mode == '--long' else 120)
    evidence = None
    if 'VOICE_EVIDENCE' in os.environ:
        evidence = Path(os.environ['VOICE_EVIDENCE']) / path
        evidence.mkdir(mode=0o700)
        with (evidence / 'events.log').open('x') as log:
            os.dup2(log.fileno(), 1)
            os.dup2(log.fileno(), 2)
    with tempfile.TemporaryDirectory(prefix='voice-') as scratch:
        print('scratch', scratch, 'start', time.time_ns(), time.monotonic_ns(), flush=True)
        try:
            run(binary, scratch, path, mode, barrier)
        finally:
            signal.alarm(0)
            if evidence:
                # Explicit allowlist, never archive the profile or its parent.
                for name in (['Alice', 'Bob'] if path == 'A' else ['Alice', 'Bob', 'Tcp', 'Udp']):
                    for suffix in ['.raw', '.warm', '/output.raw', '/scheduled.raw']:
                        source = Path(scratch) / (name + suffix)
                        if source.is_file() and not source.is_symlink():
                            shutil.copyfile(source, evidence / (name + suffix.replace('/', '-')))
                    with (evidence / (name + '-input.pcm')).open('xb') as out:
                        for index in range(360):
                            source = Path(scratch) / f'{name}-{index}.pcm'
                            if not source.is_file():
                                break
                            with source.open('rb') as block:
                                shutil.copyfileobj(block, out)
                with (evidence / 'digests.txt').open('x') as out:
                    for item in sorted(evidence.iterdir()):
                        if item.suffix in ('.raw', '.pcm', '.warm'):
                            with item.open('rb') as stream:
                                print(hashlib.file_digest(stream, 'sha256').hexdigest(), item.name, file=out)
            print('finished', time.time_ns(), time.monotonic_ns(), flush=True)


if __name__ == '__main__':
    if len(sys.argv) == 1:
        build('clean')
    if len(sys.argv) == 2 and sys.argv[1] in ('--exercise', '--loss', '--handover', '--long'):
        build(sys.argv[1])
    binary, mode = sys.argv[1:]
    ctx = multiprocessing.get_context('fork')
    barrier = ctx.Barrier(2)
    workers = [ctx.Process(target=isolated, args=(binary, path, mode, barrier)) for path in ('A', 'B')]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join()
    print('statuses', dict(zip(('A', 'B'), (w.exitcode for w in workers))), flush=True)
    if any(worker.exitcode for worker in workers):
        raise SystemExit('stock fixture failed')
