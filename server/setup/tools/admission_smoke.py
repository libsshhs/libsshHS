#!/usr/bin/env python3
"""Bounded local reproductions of P4-01 with real OpenSSH and native SSH.

Only loopback sources and our own fixture descendants are touched. This is not a
root/systemd/PAM test or a distributed/network-capacity denial-of-service test.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import pwd
import socket
import subprocess as sp
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src/hotstone-login'))
sys.path.insert(0, str(ROOT / 'tools'))
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from login_keys import public_line
from managed_listener_smoke import direct_children, load_key, unused_port, wait_status
from preauth import IDENTIFICATION, MAX_PREFIX, ready
from setup_config import Settings


def until_children(supervisor, count, timeout=5):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        children = direct_children(supervisor.pid)
        if len(children) == count:
            return children
        if supervisor.poll() is not None:
            raise AssertionError('Fixture supervisor exited')
        time.sleep(.02)
    raise AssertionError(f'Expected {count} broker processes, got {len(children)}')


def capture_kexinit(common, account):
    """Obtain a genuine initial packet from the installed OpenSSH client."""
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        listener.listen()
        listener.settimeout(5)
        client = sp.Popen([*common, '-p', str(listener.getsockname()[1]), account.pw_name + '@127.0.0.1', 'true'],
                          stdout=sp.DEVNULL, stderr=sp.PIPE)
        try:
            conn, _ = listener.accept()
            with conn:
                conn.settimeout(5)
                conn.sendall(IDENTIFICATION)
                prefix = bytearray()
                while not ready(prefix):
                    data = conn.recv(MAX_PREFIX - len(prefix))
                    if not data:
                        raise AssertionError('OpenSSH did not send its initial KEXINIT')
                    prefix.extend(data)
                return bytes(prefix)
        finally:
            try:
                client.communicate(timeout=5)
            except sp.TimeoutExpired:
                client.kill()
                client.communicate()


def memory(pid):
    values = {}
    for line in Path(f'/proc/{pid}/status').read_text().splitlines():
        key, _, value = line.partition(':')
        if key in ('VmRSS', 'RssAnon'):
            values[key + '_KiB'] = int(value.split()[0])
    return values


def run(library, output, *, reserved=False):
    if os.getuid() == 0:
        raise PermissionError('This fixture must run unprivileged')
    account = pwd.getpwuid(os.getuid())
    results = {'uid': os.getuid(), 'library_sha256': hashlib.sha256(library.read_bytes()).hexdigest(),
               'checks': {}, 'limitations': ['Loopback only, same UID; no privileged production deployment',
                   'No actual PAM/logind, systemd cgroup or root transition',
                   'RSS sample is supervisor-only, not MemoryCurrent or a worst-case OOM test',
                   'Unknown distributed sources can still consume finite resources; source network restrictions remain useful']}
    with tempfile.TemporaryDirectory(prefix='.hotstone-admission-', dir=account.pw_dir) as temporary:
        directory = Path(temporary)
        for name in ('host', 'login'):
            key = Ed25519PrivateKey.generate()
            path = directory / name
            path.write_bytes(key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.OpenSSH, ser.NoEncryption()))
            path.chmod(0o600)
        settings = Settings(account.pw_name, '127.0.0.1', unused_port(), directory / 'login.pub', banner='',
                            admin_networks=('127.0.0.1/32',) if reserved else ())
        (directory / 'active.toml').write_bytes(settings.dump())
        (directory / 'active.toml').chmod(0o600)
        known = directory / 'known_hosts'
        known.write_bytes(b'hotstone-continuity ' + public_line(load_key(directory / 'host').public_key()))
        common = ['ssh', '-F', 'none', '-T', '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes',
                  '-o', 'IdentityAgent=none', '-o', 'ControlMaster=no', '-o', 'StrictHostKeyChecking=yes',
                  '-o', 'HostKeyAlias=hotstone-continuity', '-o', f'UserKnownHostsFile={known}',
                  '-o', 'GlobalKnownHostsFile=none', '-o', 'ConnectTimeout=3', '-i', str(directory / 'login')]
        genuine_prefix = capture_kexinit(common, account)
        results['client_prefix_bytes'] = len(genuine_prefix)
        peers = []
        with (directory / 'supervisor.log').open('wb') as log:
            supervisor = sp.Popen([sys.executable, '-I', '-B', str(ROOT / 'tools/managed_listener_smoke.py'),
                                   '--fixture-supervisor', str(directory), '--library', str(library)],
                                  stdout=sp.DEVNULL, stderr=log)
            try:
                state = wait_status(directory / 'status.json', supervisor)
                results['runtime_code_sha256'] = state['code_sha256']
                results['baseline_supervisor_memory'] = memory(supervisor.pid)
                results['admin_networks'] = list(settings.admin_networks)
                results['reserved_admin_slots'] = state['reserved_admin_slots']

                def connect(source, prefix=b''):
                    conn = socket.create_connection(('127.0.0.1', settings.port), timeout=3,
                                                    source_address=(source, 0))
                    peers.append(conn)
                    conn.settimeout(3)
                    if prefix:
                        conn.sendall(prefix)
                    banner = bytearray()
                    while len(banner) < len(IDENTIFICATION):
                        data = conn.recv(len(IDENTIFICATION) - len(banner))
                        if not data:
                            raise AssertionError('Preflight identification missing')
                        banner.extend(data)
                    if banner != IDENTIFICATION:
                        raise AssertionError('Unexpected server identification')
                    return conn

                def fresh_login():
                    before = time.monotonic()
                    result = sp.run([*common, '-p', str(settings.port), account.pw_name + '@127.0.0.1',
                                     'printf ADMIN_OK'], capture_output=True, timeout=12)
                    if result.returncode or result.stdout != b'ADMIN_OK':
                        raise AssertionError('Administrator login failed: ' + result.stderr.decode(errors='replace'))
                    return round(time.monotonic() - before, 6)

                if reserved:
                    leaders = []
                    for address in range(32, 40):
                        conn = connect(f'127.0.0.{address}', genuine_prefix)
                        if address < 38:
                            leaders.append(conn)
                    for conn in leaders:
                        header = bytearray()
                        while len(header) < 6:
                            data = conn.recv(6 - len(header))
                            if not data:
                                raise AssertionError('Native handshake did not remain active')
                            header.extend(data)
                        if header[5] != 20:
                            raise AssertionError('Expected native server KEXINIT')
                    children = until_children(supervisor, 6)
                    results['checks']['eight_untrusted_kex_sources_fill_only_six_normal_workers'] = len(children)
                    # Fill every ordinary cheap slot with *complete* KEXINITs:
                    # reserve enforcement must not depend on silent eviction.
                    for address in range(32, 48):
                        for _ in range(3 if address < 40 else 4):
                            if len(peers) == 62:
                                break
                            connect(f'127.0.0.{address}', genuine_prefix)
                        if len(peers) == 62:
                            break
                    if len(peers) != 62:
                        raise AssertionError('Did not fill normal preauth capacity')
                    rejected = socket.create_connection(('127.0.0.1', settings.port), timeout=3,
                                                        source_address=('127.0.0.80', 0))
                    with rejected:
                        rejected.settimeout(3)
                        try:
                            rejected.sendall(genuine_prefix)
                            rejected_data = rejected.recv(len(IDENTIFICATION))
                        except ConnectionResetError:
                            rejected_data = b''
                        if rejected_data:
                            raise AssertionError('Untrusted peer consumed reserved preauth capacity')
                    results['checks']['sixty_two_ready_untrusted_peers_leave_two_reserved_slots'] = True
                    results['checks']['trusted_admin_login_with_full_normal_ready_pool_seconds'] = fresh_login()
                    until_children(supervisor, 6)
                    wrong_key = Ed25519PrivateKey.generate()
                    wrong = directory / 'wrong-key'
                    wrong.write_bytes(wrong_key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.OpenSSH, ser.NoEncryption()))
                    wrong.chmod(0o600)
                    wrong_result = sp.run([*common[:-1], str(wrong), '-p', str(settings.port),
                                           account.pw_name + '@127.0.0.1', 'printf SHOULD_NOT_RUN'],
                                          capture_output=True, timeout=12)
                    if wrong_result.returncode != 255 or wrong_result.stdout:
                        raise AssertionError('Trusted-source wrong key was not rejected')
                    results['checks']['trusted_network_still_rejects_wrong_authentication_key'] = True
                    until_children(supervisor, 6)
                    results['checks']['trusted_admin_login_after_wrong_key_seconds'] = fresh_login()
                    until_children(supervisor, 6)
                else:
                    for address in range(2, 6):
                        for _ in range(4):
                            connect(f'127.0.0.{address}')
                    if direct_children(supervisor.pid):
                        raise AssertionError('Silent connections allocated expensive broker processes')
                    results['checks']['four_sources_sixteen_silent_connections_no_broker'] = True
                    results['checks']['admin_login_with_four_silent_sources_seconds'] = fresh_login()
                    until_children(supervisor, 0)

                    # Reach the complete cheap pool while keeping one source per
                    # four sockets, then prove a fresh legitimate source gets a slot.
                    for address in range(6, 18):
                        for _ in range(4):
                            connect(f'127.0.0.{address}')
                    if len(peers) != 64 or direct_children(supervisor.pid):
                        raise AssertionError('The 64-slot cheap gate allocated brokers')
                    results['checks']['full_sixty_four_silent_pool_no_broker'] = True
                    results['full_cheap_pool_supervisor_memory'] = memory(supervisor.pid)
                    results['checks']['admin_login_with_full_silent_pool_seconds'] = fresh_login()
                    until_children(supervisor, 0)
                    for conn in peers:
                        conn.close()
                    peers.clear()

                    leaders = []
                    for address in range(32, 36):
                        for item in range(4):
                            conn = connect(f'127.0.0.{address}', genuine_prefix)
                            if item == 0:
                                leaders.append(conn)
                    # A server KEXINIT from each native engine proves that these
                    # four brokers passed the gate and are waiting for SSH progress.
                    for conn in leaders:
                        header = bytearray()
                        while len(header) < 6:
                            data = conn.recv(6 - len(header))
                            if not data:
                                raise AssertionError('Native handshake did not remain active')
                            header.extend(data)
                        if header[5] != 20:
                            raise AssertionError('Expected native server KEXINIT')
                    children = until_children(supervisor, 4)
                    results['checks']['four_sources_sixteen_complete_kex_only_four_brokers'] = len(children)
                    results['checks']['admin_login_with_four_stalled_kex_sources_seconds'] = fresh_login()
                    until_children(supervisor, 4)
                results['status'] = 'passed'
            finally:
                for conn in peers:
                    conn.close()
                supervisor.terminate()
                try:
                    supervisor.wait(timeout=5)
                except sp.TimeoutExpired:
                    supervisor.kill()
                    supervisor.wait()
                log.flush()
                results['supervisor_log'] = (directory / 'supervisor.log').read_text(errors='replace')
                output.parent.mkdir(parents=True, exist_ok=True)
                output.write_text(json.dumps(results, indent=2) + '\n')
    return results


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--library', type=Path)
    parser.add_argument('--package', type=Path)
    parser.add_argument('--output', type=Path, default=ROOT / 'test-results/admission-smoke.json')
    args = parser.parse_args()
    if args.library:
        result = run(args.library.resolve(), args.output.resolve())
        result['admin_reservation'] = run(args.library.resolve(), args.output.resolve(), reserved=True)
        args.output.write_text(json.dumps(result, indent=2) + '\n')
    else:
        package = args.package or ROOT / 'vendor' / ('libsshhs-server1_' + json.loads(
            (ROOT / 'vendor/native-build.json').read_text())['version'] + '_amd64.deb')
        with tempfile.TemporaryDirectory(prefix='.hotstone-admission-deb-', dir=pwd.getpwuid(os.getuid()).pw_dir) as directory:
            sp.run(['dpkg-deb', '-x', str(package), directory], check=True)
            result = run(Path(directory) / 'usr/lib/x86_64-linux-gnu/libsshhs_server.so.1', args.output.resolve())
            result['admin_reservation'] = run(Path(directory) / 'usr/lib/x86_64-linux-gnu/libsshhs_server.so.1',
                                               args.output.resolve(), reserved=True)
            result['native_package_sha256'] = hashlib.sha256(package.read_bytes()).hexdigest()
            args.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({key: value for key, value in result.items() if key not in ('supervisor_log', 'admin_reservation')}, indent=2))
    if 'admin_reservation' in result:
        print(json.dumps({'admin_reservation': {key: value for key, value in result['admin_reservation'].items()
                                               if key != 'supervisor_log'}}, indent=2))
