#!/usr/bin/env python3
"""Real native/parser/broker loopback checks without root, PAM or systemd claims."""
import argparse
from contextlib import contextmanager
import json
import hashlib
import os
from pathlib import Path
import pwd
import socket
import subprocess as sp
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src/hotstone-login'))
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from login_keys import public_line
from login_server import serve_connection
from setup_config import Settings


def run(library, output):
    if os.getuid() == 0:
        raise PermissionError('This protocol fixture is intentionally unprivileged')
    account = pwd.getpwuid(os.getuid())
    results = {'uid': os.getuid(), 'library': str(library),
               'library_sha256': hashlib.sha256(library.read_bytes()).hexdigest(),
               'test_client_sha256': hashlib.sha256((ROOT / 'vendor/test-only/libsshhs_client.so.1').read_bytes()).hexdigest(),
               'checks': {},
               'limitations': ['Same UID fixture; no real privilege transition',
                              'No PAM or logind system session', 'No package installation or systemd activation']}
    with tempfile.TemporaryDirectory(prefix='.hotstone-privsep-', dir=account.pw_dir) as directory:
        temp = Path(directory)
        host, login, wrong = [Ed25519PrivateKey.generate() for _ in range(3)]
        for name, key in [('login', login), ('wrong', wrong)]:
            path = temp / name
            path.write_bytes(key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.OpenSSH, ser.NoEncryption()))
            path.chmod(0o600)
        settings = Settings(account.pw_name, '127.0.0.1', 2223, temp / 'login.pub', banner='')
        stop = threading.Event()
        workers = []
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            listener.listen()
            listener.settimeout(.2)
            port = listener.getsockname()[1]
            known = temp / 'known'
            known.write_bytes(f'[127.0.0.1]:{port} '.encode() + public_line(host.public_key()))
            def handle(conn):
                with conn:
                    serve_connection(conn, settings, library, test_identity=(host, login.public_key(), account))
            def accept():
                while not stop.is_set():
                    try:
                        conn, _ = listener.accept()
                    except TimeoutError:
                        continue
                    thread = threading.Thread(target=handle, args=(conn,))
                    workers.append(thread)
                    thread.start()
            acceptor = threading.Thread(target=accept)
            acceptor.start()
            common = ['-F', 'none', '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes', '-o', 'IdentityAgent=none',
                      '-o', 'StrictHostKeyChecking=yes', '-o', f'UserKnownHostsFile={known}',
                      '-o', 'GlobalKnownHostsFile=none', '-o', 'ConnectTimeout=5', '-p', str(port)]
            try:
                for label, identity, command, expected in [
                        ('valid_login', 'login', 'id -un', 0),
                        ('wrong_key', 'wrong', 'true', 255),
                        ('normal_exit', 'login', 'exit 40', 40),
                        ('realtime_signal', 'login', 'kill -40 $$', 255)]:
                    result = sp.run(['ssh', '-vv', *common, '-i', str(temp / identity),
                                     account.pw_name + '@127.0.0.1', command], capture_output=True, timeout=30)
                    result_data = {'returncode': result.returncode, 'stdout': result.stdout.decode(errors='replace'),
                                   'exit_signal': b'rtype exit-signal' in result.stderr,
                                   'stderr_tail': result.stderr[-2500:].decode(errors='replace')}
                    results['checks'][label] = result_data
                    if result.returncode != expected:
                        raise AssertionError(f'{label}: unexpected exit {result.returncode}: {result_data}')
                    if label == 'valid_login' and result.stdout != (account.pw_name + '\n').encode():
                        raise AssertionError('The broker returned the wrong Linux account')
                    if label == 'realtime_signal' and not result_data['exit_signal']:
                        raise AssertionError('A realtime signal did not produce an SSH exit-signal')
                result = sp.run(['ssh', *common, '-i', str(temp / 'login'), '-tt',
                                 account.pw_name + '@127.0.0.1',
                                 "printf 'PTY_READY\\n'; test -t 0; exit 23"], capture_output=True, timeout=30)
                if result.returncode != 23 or b'PTY_READY' not in result.stdout:
                    raise AssertionError('Brokered PTY command failed: ' + repr(result))
                results['checks']['pty'] = {'returncode': result.returncode, 'terminal_output': True}

                upload, download, remote = temp / 'upload', temp / 'download', temp / 'remote'
                remote_name = temp.name + '/remote'
                upload.write_bytes(os.urandom(65537))
                sftp_options = common[:-2] + ['-P', str(port)]
                result = sp.run(['sftp', *sftp_options, '-i', str(temp / 'login'), '-b', '-',
                                 account.pw_name + '@127.0.0.1'], capture_output=True, timeout=30,
                                input=f'put "{upload}" "{remote_name}"\nget "{remote_name}" "{download}"\nrm "{remote_name}"\n'.encode())
                if result.returncode or download.read_bytes() != upload.read_bytes() or remote.exists():
                    raise AssertionError('Brokered SFTP round trip failed: ' + repr(result))
                results['checks']['sftp'] = {'returncode': 0, 'bytes_roundtripped': 65537, 'remote_removed': True}

                result = sp.run(['ssh', '-vv', *common, '-o', 'RekeyLimit=64K', '-i', str(temp / 'login'),
                                 account.pw_name + '@127.0.0.1',
                                 'dd if=/dev/zero bs=1024 count=192 status=none'], capture_output=True, timeout=30)
                exchanges = result.stderr.count(b'SSH2_MSG_NEWKEYS received')
                if result.returncode or result.stdout != bytes(192 * 1024) or exchanges < 2:
                    raise AssertionError(f'Brokered rekey failed: rc={result.returncode} exchanges={exchanges} {result.stderr[-2000:]!r}')
                results['checks']['rekey'] = {'returncode': 0, 'bytes': len(result.stdout), 'client_observed_exchanges': exchanges}

                # Both commands traverse the same authenticated native worker.
                # A non-POSIX realtime signal must close only its own channel.
                from libsshhs import Library, Request
                import select
                import struct
                client = Library('client', ROOT / 'vendor/test-only/libsshhs_client.so.1')
                output_by_channel, signals, finished = {}, {}, set()
                with socket.create_connection(('127.0.0.1', port), timeout=15) as multiplex:
                    def events(kind, ident, data):
                        if kind in (15, 16):
                            output_by_channel[ident] = output_by_channel.get(ident, b'') + data
                            return struct.pack('>I', len(data)) if data else b''
                        if kind in (8, 38):
                            return b'\x01' if select.select([multiplex], [], [], 1 if kind == 38 else 0)[0] else b''
                        if kind == 37:
                            signals[ident] = data
                        if kind == 17:
                            finished.add(ident)
                        if kind == 40:
                            raise AssertionError('Multiplex request denied: ' + repr(data))
                        return b''
                    client.run(account.pw_name,
                               host.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw),
                               login.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw),
                               multiplex.recv, multiplex.sendall, login.sign, events,
                               requests=[Request(service=2, argument=b'kill -40 $$'),
                                         Request(service=2, argument=b'sleep 0.1; printf AFTER_SIGNAL')])
                if len(finished) != 2 or not signals or b'AFTER_SIGNAL' not in output_by_channel.values():
                    raise AssertionError('Realtime signal affected another channel on the same connection')
                results['checks']['multiplex_after_realtime_signal'] = {
                    'returncode': 0, 'same_connection': True, 'finished_channels': len(finished),
                    'signal_channels': sorted(signals), 'test_client': 'bundled native client, test-only'}
                results['status'] = 'passed'
            finally:
                stop.set()
                acceptor.join()
                for thread in workers:
                    thread.join(timeout=25)
        results['temporary_keys_removed'] = True
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(results, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({key: value for key, value in results.items() if key != 'checks'}, indent=2))
    return results


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group()
    source.add_argument('--library', type=Path)
    source.add_argument('--package', type=Path, default=ROOT / 'vendor/libsshhs-server1_0.12.0~beta.3+hotstone.2-1_amd64.deb')
    parser.add_argument('--output', type=Path, default=ROOT / 'test-results/privsep-smoke.json')
    args = parser.parse_args()
    if args.library:
        run(args.library.resolve(), args.output.resolve())
    else:
        with tempfile.TemporaryDirectory(prefix='.hotstone-deb-test-', dir=pwd.getpwuid(os.getuid()).pw_dir) as directory:
            sp.run(['dpkg-deb', '-x', str(args.package), directory], check=True)
            library = Path(directory) / 'usr/lib/x86_64-linux-gnu/libsshhs_server.so.1'
            results = run(library, args.output.resolve())
            results['native_package_sha256'] = hashlib.sha256(args.package.read_bytes()).hexdigest()
            args.output.write_text(json.dumps(results, ensure_ascii=False, indent=2) + '\n')
