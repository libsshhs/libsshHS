#!/usr/bin/env python3
"""OpenSSH regress sk-dummy to HotStone loopback. No hardware, PAM or root."""
import os
from pathlib import Path
import pwd
import socket
import subprocess as sp
import sys
import tempfile
import threading

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src/hotstone-login'))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from login_keys import public_line, login_public, fingerprint
from login_server import serve_connection
from setup_config import Settings


def run(library, provider):
    if not os.getuid():
        raise PermissionError("Use an unprivileged test account")
    account = pwd.getpwuid(os.getuid())
    host = Ed25519PrivateKey.generate()
    with tempfile.TemporaryDirectory() as name:
        temp = Path(name)
        for label in ('uv', 'touch', 'plain'):
            args = ['ssh-keygen', '-q', '-N', '', '-f', temp / label, '-t']
            if label == 'plain':
                args += ['ed25519']
            else:
                args += ['ed25519-sk', '-w', provider, '-O', 'application=ssh:hotstone']
                if label == 'uv':
                    args += ['-O', 'verify-required']
            sp.run(args, check=True, timeout=15, stdin=sp.DEVNULL)
        settings = Settings(account.pw_name, '127.0.0.1', 2223, temp / 'uv.pub', banner='', require_fido2=True)

        def login(label, identity, allowed):
            key = login_public((temp / (identity + '.pub')).read_bytes())
            assert fingerprint(key) == sp.check_output(['ssh-keygen', '-lf', temp / (identity + '.pub')]).decode().split()[1]
            with socket.socket() as listener:
                listener.bind(('127.0.0.1', 0))
                listener.listen()
                listener.settimeout(10)
                port = listener.getsockname()[1]
                known = temp / 'known'
                known.write_bytes(f'[127.0.0.1]:{port} '.encode() + public_line(host.public_key()))
                authenticated = []

                def accept():
                    conn, _ = listener.accept()
                    with conn:
                        authenticated.append(serve_connection(conn, settings, library,
                                             test_identity=(host, key, account, temp)))

                worker = threading.Thread(target=accept)
                worker.start()
                result = sp.run(['ssh', '-vv', '-F', 'none', '-o', 'IdentitiesOnly=yes',
                                 '-o', 'IdentityAgent=none', '-o', 'StrictHostKeyChecking=yes',
                                 '-o', f'UserKnownHostsFile={known}', '-o', 'GlobalKnownHostsFile=none',
                                 '-o', f'SecurityKeyProvider={provider}', '-o', 'PasswordAuthentication=no',
                                 '-p', str(port), '-i', temp / label,
                                 account.pw_name + '@127.0.0.1', 'id -un'],
                                capture_output=True, stdin=sp.DEVNULL, timeout=15)
                worker.join(10)
                if (authenticated != [allowed] or result.returncode != (0 if allowed else 255)
                        or result.stdout != ((account.pw_name + '\n').encode() if allowed else b'')):
                    raise AssertionError((label, identity, authenticated, result.returncode, result.stderr[-2000:]))
                print('PASS', label, identity, 'allowed' if allowed else 'denied')

        login('uv', 'uv', True)
        # Regress sk-dummy always signs counter 0x12345678.
        login('uv', 'uv', False)
        login('touch', 'touch', False)
        login('plain', 'uv', False)
        login('uv', 'touch', False)


if __name__ == '__main__':
    run(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
