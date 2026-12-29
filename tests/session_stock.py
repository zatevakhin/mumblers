"""Run the session tests against disposable stock peers, never the user's profile."""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import sqlite3
import subprocess as sp
import sys
import tempfile
import time

from voice_stock import child, identity, murmur


def build():
    messages = sp.check_output(['cargo', 'test', '--locked', '--test', 'interop_session',
                                '--no-run', '--message-format=json'])
    binary, = [m['executable'] for m in map(json.loads, messages.splitlines())
               if m.get('executable') and m['target']['name'] == 'interop_session']
    with tempfile.TemporaryDirectory() as builds:
        daemon = Path(binary).parents[1] / 'mumblersd'
        for name, features in [('before', []), ('after', ['--features', 'audio'])]:
            sp.run(['cargo', 'build', '--locked', '--bin', 'mumblersd', *features], check=True)
            shutil.copy(daemon, Path(builds) / name)
        sp.run(['unshare', '--map-current-user', '--net', '--keep-caps', 'sh', '-ec',
                'ip link set lo up; exec "$@"', 'sh', sys.executable, '-B', __file__, binary, builds], check=True)


def stock_server(test, root, env, port, password):
    version = sp.check_output(['mumble-server', '--version'], env=env, stderr=sp.STDOUT).strip()
    if version != b'Mumble server version 1.5.939':
        raise RuntimeError('requires Murmur 1.5.939')
    print(version.decode(), flush=True)
    Path('server.ini').write_text(f'sslCert={root}/server.crt\nsslKey={root}/server.key\n'
                                  f'host=127.0.0.1\nport={port}\ndatabase={root}/scratch.sqlite\n'
                                  f'serverpassword={password}\nbonjour=false\nice=\nlogfile=\nautobanAttempts=0\n')
    with murmur(root, env, port):
        pass
    with contextlib.closing(sqlite3.connect('scratch.sqlite')) as db:
        db.executemany('INSERT INTO channels(server_id,channel_id,parent_id,name) VALUES(1,?,0,?)',
                       [(1, 'Lobby'), (2, 'Staff')])
        db.execute("INSERT INTO acl(server_id,channel_id,priority,group_name,apply_here,apply_sub,grantpriv,revokepriv) VALUES(1,2,1,'all',1,1,0,4)")
        db.commit()
    with murmur(root, env, port):
        sp.run([test, '--ignored', '--exact', 'stock_murmur'], env=env, check=True, timeout=40)


def wait_for(predicate, proc):
    end = time.monotonic() + 8
    while not predicate():
        if proc.poll() is not None or time.monotonic() > end:
            raise RuntimeError('fixture readiness failed')
        time.sleep(.05)


def desktop(test, root, env, port, password):
    # Wildcard family lets Xvfb choose an unused display; only this profile has the cookie.
    cookie = secrets.token_bytes(16)
    Path('auth').write_bytes(b'\xff\xff\0\0\0\0\0\x12MIT-MAGIC-COOKIE-1\0\x10' + cookie)
    env = dict(env, XAUTHORITY=root + '/auth', PULSE_SERVER='unix:' + root + '/unused',
               SSL_CERT_FILE=root + '/server.crt', QT_QPA_PLATFORM='xcb', ALSA_CONFIG_PATH='/dev/null')
    with child(['Xvfb', '-displayfd', '1', '-auth', 'auth', '-nolisten', 'tcp', '-screen', '0', '1200x900x24'],
               env=env, stdout=sp.PIPE) as display:
        env['DISPLAY'] = ':' + str(int(display.stdout.readline()))
        version = sp.check_output(['mumble', '--version'], env=env, stderr=sp.STDOUT)
        if b'1.5.939' not in version:
            raise RuntimeError('requires stock Mumble 1.5.939')
        print('Mumble 1.5.939', flush=True)
        identity(env, 'Desktop')
        sp.run(['openssl', 'pkcs12', '-export', '-inkey', 'Desktop.key', '-in', 'Desktop.crt',
                '-out', 'MumbleAutomaticCertificateBackup.p12', '-passout', 'pass:'], env=env, check=True)
        settings = {'settings_version': 1, 'misc': {'audio_wizard_has_been_shown': True,
                    'database_location': root + '/desktop.sqlite'}, 'update': {'check_for_updates': False},
                    'audio': {'input_system': 'PulseAudio', 'output_system': 'PulseAudio'}}
        Path('settings.json').write_text(json.dumps(settings))
        with contextlib.closing(sqlite3.connect('desktop.sqlite')) as db:
            db.execute('CREATE TABLE cert(hostname TEXT, port INTEGER, digest TEXT)')
            db.execute('INSERT INTO cert VALUES(?,?,?)', ('127.0.0.1', port, hashlib.sha1(Path('server.der').read_bytes()).hexdigest()))
            db.commit()
        with child([test, '--ignored', '--exact', 'stock_desktop', '--nocapture'], env=env) as observer:
            wait_for(Path('ready').exists, observer)
            for i, room in enumerate(('Lobby', '')):
                url = f'mumble://Desktop:{password}@127.0.0.1:{port}/{room}?version=1.5.939'
                with child(['mumble', '-m', '-c', root + '/settings.json', '--default-certificate-dir', root, url],
                           env=env, stderr=sp.DEVNULL) as gui:
                    if not i:
                        interact(env, gui)
                    wait_for(Path(f'joined{i}').exists, observer)
                    sp.run(['xdotool', 'search', '--onlyvisible', '--name', '^Mumble$', 'windowfocus', 'key', 'ctrl+q'], env=env, check=True, timeout=3)
                    assert gui.wait(timeout=4) == 0
                wait_for(Path(f'left{i}').exists, observer)
            assert observer.wait(timeout=3) == 0


def interact(env, gui):
    def x(*args):
        return sp.check_output(['xdotool', *args], env=env, timeout=3).decode().strip()
    def log():
        x('mousemove', '--window', win, '100', '300', 'click', '1', 'key', 'ctrl+a', 'ctrl+c')
        return sp.run(['xclip', '-selection', 'clipboard', '-o'], env=env, stdout=sp.PIPE, timeout=2).stdout.decode()
    win = x('search', '--sync', '--onlyvisible', '--name', '^Mumble$').splitlines()[0]
    x('windowfocus', win, 'windowsize', win, '1000', '750')
    wait_for(lambda: 'Witness: proofFromWitness' in log(), gui)
    x('mousemove', '--window', win, '780', '300', 'click', '1', 'key', 'End', 'Return')
    wait_for(lambda: 'Unable to Enter into Staff' in log(), gui)
    transcript = log()
    assert 'You joined Lobby.' in transcript
    for notice in ('Recording stopped', 'priority speaker', 'unmuted', 'unsuppressed'):
        assert notice not in transcript, f'spurious move notification: {notice}'
    x('mousemove', '--window', win, '780', '300', 'click', '1', 'key', 'End', 'Up', 'Return')
    dialog = x('search', '--sync', '--onlyvisible', '--name', '^Sending message to Witness$')
    x('windowfocus', dialog)
    x('type', 'proofFromDesktop')
    x('key', 'ctrl+Return')
    print('Desktop: Lobby, inbound private text, Staff denial, Witness selected', flush=True)


def owner(test, builds, root, env, port, password):
    sp.run([builds / 'before', 'config', '--init'], env=env, check=True)
    config = Path('mumblers.toml')
    config.write_text(f"bind_port={port}\nudp_bind_port=0\ncertificate='server.crt'\nprivate_key='server.key'\n"
                      f"password='{password}'\nallow_anonymous=true\n[[channels]]\nname='Lobby'\n"
                      "[[channels]]\nname='Staff'\n[[permissions]]\nchannel='/Staff'\ndeny=4\n")
    files = [config, Path('server.crt'), Path('server.key')]
    original = [p.read_bytes() for p in files]
    previous = None
    for name in ('before', 'after'):
        shutil.copy(builds / name, 'update')
        with open('update', 'rb') as binary:
            digest = hashlib.file_digest(binary, 'sha256').hexdigest()
        assert digest != previous
        previous = digest
        print(name, digest, flush=True)
        os.replace('update', 'mumblersd')
        shown = sp.check_output(['./mumblersd', 'config'], env=env, text=True)
        assert password not in shown and 'Staff' in shown
        with child(['./mumblersd', 'serve'], env=dict(env, RUST_LOG='error')) as daemon:
            def listening():
                with socket.socket() as sock:
                    return sock.connect_ex(('127.0.0.1', port)) == 0
            wait_for(listening, daemon)
            sp.run([test, '--ignored', '--exact', 'owner_configuration'], env=env, check=True, timeout=40)
            assert not list(Path('.').glob('*.sqlite*'))
            if name == 'after':
                desktop(test, root, env, port, password)
            daemon.terminate()
            assert daemon.wait(timeout=5) == 0
        assert original == [p.read_bytes() for p in files]
        assert all(not p.stat().st_mode & 0o077 for p in files)


def run(test, builds):
    if socket.if_nameindex() != [(1, 'lo')]:
        raise RuntimeError('private loopback required')
    os.umask(0o077)
    for role in (stock_server, owner):
        with tempfile.TemporaryDirectory() as root, contextlib.chdir(root):
            with socket.socket() as sock:
                sock.bind(('127.0.0.1', 0))
                port = sock.getsockname()[1]
            env = dict(PATH=os.environ['PATH'], HOME=root, TMPDIR=root, XDG_RUNTIME_DIR=root,
                       DBUS_SESSION_BUS_ADDRESS='disabled:', SESSION_PORT=str(port), LANG='C.UTF-8')
            sp.run(['openssl', 'req', '-new', '-x509', '-nodes', '-newkey', 'rsa:2048',
                    '-subj', '/CN=localhost', '-addext', 'subjectAltName=IP:127.0.0.1',
                    '-addext', 'basicConstraints=critical,CA:FALSE', '-keyout', 'server.key',
                    '-out', 'server.crt'], env=env, check=True, stderr=sp.DEVNULL)
            sp.run(['openssl', 'x509', '-in', 'server.crt', '-outform', 'DER', '-out', 'server.der'], env=env, check=True)
            password = secrets.token_hex(12)
            Path('password').write_text(password)
            args = [root, env, port, password]
            if role == owner:
                owner(test, builds, *args)
            else:
                stock_server(test, *args)


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('fixture assertions require Python without -O')
    if len(sys.argv) == 1:
        build()
    else:
        run(sys.argv[1], Path(sys.argv[2]))
