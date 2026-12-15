#!/usr/bin/env python3
"""Real SSH continuity across managed-listener reloads, deliberately one UID.

This never starts a root service or changes systemd/PAM. Fixture-only child
entrypoints require a non-root existing user and loopback. Native transport,
SSH crypto, sealed settings and the supervisor event loop are real.
"""
import argparse
from dataclasses import replace
import errno
import hashlib
import json
import os
from pathlib import Path
import pwd
import select
import signal
import socket
import subprocess as sp
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src/hotstone-login'))
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import listener_runtime as runtime
from login_keys import public_line
from login_server import serve_connection
from setup_config import Settings
from preauth import MAX_PREFIX


def load_key(path):
    return ser.load_ssh_private_key(Path(path).read_bytes(), password=None)


def unused_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def fixture(args):
    if os.getuid() == 0:
        raise PermissionError('This fixture must never run as root')
    account = pwd.getpwuid(os.getuid())
    directory = args.fixture_broker or args.fixture_supervisor
    directory = directory.resolve()
    if directory.stat().st_uid != os.getuid() or directory.stat().st_mode & 0o077:
        raise PermissionError('A private fixture directory is required')
    if args.fixture_broker:
        settings = Settings.from_bytes(runtime.read_snapshot(args.settings_fd, owner=os.getuid()))
        if settings.address != '127.0.0.1' or settings.user != account.pw_name:
            raise PermissionError('Fixture identity and listener must remain local')
        with socket.socket(fileno=os.dup(0)) as conn:
            serve_connection(conn, settings, args.library, status_fd=args.status_fd,
                             test_identity=(load_key(directory / 'host'),
                                            load_key(directory / 'login').public_key(), account),
                             preamble=runtime.read_snapshot(args.preamble_fd, owner=os.getuid(), maximum=MAX_PREFIX)
                             if args.preamble_fd is not None else b'')
        return
    args.settings = directory / 'active.toml'
    settings = Settings.from_bytes(args.settings.read_bytes())
    if settings.address != '127.0.0.1' or settings.user != account.pw_name:
        raise PermissionError('Fixture identity and listener must remain local')
    # These substitutions exist only in this non-root test executable. The
    # packaged root runtime has no environment/CLI switch that disables trust.
    runtime.trusted_file = lambda path, **kwargs: Path(path).read_bytes()
    original_write = runtime.write_status
    def private_fixture(path, owner):
        if Path(path).parent != directory or owner != os.getuid():
            raise PermissionError('Fixture status escaped its private directory')
    runtime._status_directory = private_fixture
    runtime.write_status = lambda path, value: original_write(path, value, owner=os.getuid())
    runtime.BROKER = Path(__file__).resolve()
    original_spawn = sp.Popen
    def spawn(command, **kwargs):
        failure = directory / 'fail-next-spawn'
        if failure.exists():
            failure.unlink()
            raise OSError(errno.EAGAIN, 'injected isolated broker spawn failure')
        return original_spawn([*command, '--fixture-broker', str(directory)], **kwargs)
    runtime.subprocess.Popen = spawn
    runtime.ListenerSupervisor(args, args.settings.read_bytes(), status_path=directory / 'status.json').run()


def wait_status(path, process, sequence=-1):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise AssertionError('Fixture supervisor exited unexpectedly')
        try:
            value = json.loads(path.read_text())
            if value['reload_seq'] > sequence:
                return value
        except (FileNotFoundError, json.JSONDecodeError):
            pass
        time.sleep(.02)
    raise TimeoutError('No fresh managed-listener acknowledgment')


def send_line(process, marker):
    process.stdin.write(marker.encode() + b'\n')
    process.stdin.flush()
    if not select.select([process.stdout], [], [], 10)[0]:
        raise TimeoutError('Existing SSH connection stopped responding')
    line = process.stdout.readline()
    if line != marker.encode() + b'\n':
        raise AssertionError(f'Unexpected SSH output: {line!r}')


def direct_children(pid):
    try:
        value = Path(f'/proc/{pid}/task/{pid}/children').read_text()
        return [int(item) for item in value.split()]
    except FileNotFoundError:
        # Some sandbox kernels omit the task/children interface. Read only
        # process-parent metadata, then inspect memory solely of our descendants.
        children = []
        for directory in Path('/proc').iterdir():
            if not directory.name.isdigit():
                continue
            try:
                fields = (directory / 'stat').read_text().rpartition(') ')[2].split()
                if int(fields[1]) == pid:
                    children.append(int(directory.name))
            except (FileNotFoundError, ProcessLookupError, PermissionError):
                pass
        return children


def memory_sample(supervisor_pid, count):
    """Only our fixture descendants; no stress allocation and no OOM trigger."""
    brokers = direct_children(supervisor_pid)
    if len(brokers) != count:
        raise AssertionError(f'Expected {count} live fixture brokers, observed {len(brokers)}')
    workers = []
    for pid in brokers:
        for child in direct_children(pid):
            command = Path(f'/proc/{child}/cmdline').read_bytes().split(b'\0')
            if any(item.endswith(b'/transport_worker.py') for item in command):
                workers.append(child)
    if len(workers) != count:
        raise AssertionError(f'Expected {count} native transport workers, observed {len(workers)}')
    entries = []
    for role, pids in (('supervisor', [supervisor_pid]), ('broker', brokers), ('transport', workers)):
        for pid in pids:
            status = {}
            for line in Path(f'/proc/{pid}/status').read_text().splitlines():
                if ':' in line:
                    key, value = line.split(':', 1)
                    if key in ('VmRSS', 'RssAnon', 'RssFile', 'RssShmem'):
                        status[key] = int(value.split()[0])
            entry = {'pid': pid, 'role': role, 'status_kib': status,
                     'start_ticks': int(Path(f'/proc/{pid}/stat').read_text().rpartition(') ')[2].split()[19])}
            try:
                values = {}
                for line in Path(f'/proc/{pid}/smaps_rollup').read_text().splitlines():
                    if ':' in line:
                        key, value = line.split(':', 1)
                        if key in ('Rss', 'Pss', 'Anonymous', 'Pss_Anon', 'Pss_File', 'Pss_Shmem'):
                            values[key] = int(value.split()[0])
                entry['smaps_rollup_kib'] = values
            except (PermissionError, FileNotFoundError) as error:
                entry['smaps_rollup_unavailable'] = type(error).__name__ + ': optional kernel interface unavailable; status RSS/anonymous used'
            entries.append(entry)
    totals = {}
    for role in ('supervisor', 'broker', 'transport'):
        selected = [entry for entry in entries if entry['role'] == role]
        totals[role] = {'processes': len(selected),
                        'rss_kib_sum': sum(entry['status_kib'].get('VmRSS', 0) for entry in selected),
                        'anonymous_kib_sum': sum(entry['status_kib'].get('RssAnon', 0) for entry in selected),
                        'pss_kib_sum_where_available': sum(entry.get('smaps_rollup_kib', {}).get('Pss', 0) for entry in selected),
                        'pss_processes_available': sum('smaps_rollup_kib' in entry for entry in selected)}
    return {'connections': count, 'state': 'Authenticated SSH command sessions held idle after marker round trips',
            'scope': 'Actual unprivileged broker/native-transport protocol path; excludes client SSH processes and user commands',
            'entries': entries, 'totals_by_role': totals,
            'rss_sum_kib': sum(entry['status_kib'].get('VmRSS', 0) for entry in entries),
            'anonymous_sum_kib': sum(entry['status_kib'].get('RssAnon', 0) for entry in entries),
            'limitations': ['RSS sums count shared mapped pages more than once; this is not MemoryCurrent',
                            'No target service cgroup or enforced 1 GiB limit in this fixture',
                            'No real PAM account/session allocations or root UID transitions',
                            'One bounded idle measurement is not a worst-case workload or OOM test']}


def run(library, output, memory_connections=16):
    if os.getuid() == 0:
        raise PermissionError('This continuity fixture is intentionally unprivileged')
    account = pwd.getpwuid(os.getuid())
    results = {'uid': os.getuid(), 'library_sha256': hashlib.sha256(library.read_bytes()).hexdigest(),
               'checks': {}, 'limitations': ['Same UID, not a root privilege transition',
                   'No real PAM/logind session or systemd/OOM cgroup',
                   'Status directory ownership is adapted only in the fixture executable']}
    with tempfile.TemporaryDirectory(prefix='.hotstone-managed-', dir=account.pw_dir) as temporary:
        directory = Path(temporary)
        for name in ('host', 'login'):
            key = Ed25519PrivateKey.generate()
            path = directory / name
            path.write_bytes(key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.OpenSSH, ser.NoEncryption()))
            path.chmod(0o600)
        settings = Settings(account.pw_name, '127.0.0.1', unused_port(), directory / 'login.pub', banner='')
        active = directory / 'active.toml'
        active.write_bytes(settings.dump())
        active.chmod(0o600)
        known = directory / 'known_hosts'
        known.write_bytes(b'hotstone-continuity ' + public_line(load_key(directory / 'host').public_key()))
        common = ['ssh', '-F', 'none', '-T', '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes',
                  '-o', 'IdentityAgent=none', '-o', 'ControlMaster=no', '-o', 'StrictHostKeyChecking=yes',
                  '-o', 'HostKeyAlias=hotstone-continuity', '-o', f'UserKnownHostsFile={known}',
                  '-o', 'GlobalKnownHostsFile=none', '-o', 'ConnectTimeout=3', '-i', str(directory / 'login')]
        clients = []
        with (directory / 'supervisor.log').open('wb') as log:
            supervisor = sp.Popen([sys.executable, '-I', '-B', __file__, '--fixture-supervisor', str(directory),
                                   '--library', str(library)], stdout=sp.DEVNULL, stderr=log)
            try:
                state = wait_status(directory / 'status.json', supervisor)
                identity = {key: state[key] for key in ('pid', 'start_ticks', 'boot')}
                for ident in range(2):
                    error_log = (directory / f'client-{ident}.log').open('wb')
                    process = sp.Popen([*common, '-p', str(settings.port), account.pw_name + '@127.0.0.1',
                                        'while IFS= read -r line; do printf "%s\\n" "$line"; done'],
                                       stdin=sp.PIPE, stdout=sp.PIPE, stderr=error_log)
                    clients.append((process, error_log))
                    send_line(process, f'BEFORE_{ident}')
                results['checks']['two_real_ssh_connections'] = True

                def reload(candidate, expected_error=False):
                    nonlocal state
                    active.write_bytes(candidate.dump())
                    previous = state['reload_seq']
                    os.kill(supervisor.pid, signal.SIGHUP)
                    state = wait_status(directory / 'status.json', supervisor, previous)
                    if {key: state[key] for key in identity} != identity:
                        raise AssertionError('Supervisor identity changed during reload')
                    if bool(state['reload_error']) != expected_error:
                        raise AssertionError(f'Unexpected reload status: {state}')
                    for ident, (process, _) in enumerate(clients):
                        send_line(process, f'AFTER_{state["reload_seq"]}_{ident}')

                unchanged_endpoint = replace(settings, sftp=False)
                reload(unchanged_endpoint)
                results['checks']['same_endpoint_reload_keeps_both_connections'] = True
                prefix_changed = replace(unchanged_endpoint, source_ipv6_prefix_length=64)
                reload(prefix_changed)
                if state['source_ipv6_prefix_length'] != 64:
                    raise AssertionError('Committed IPv6 source prefix is missing from listener status')
                results['checks']['source_prefix_reload_keeps_both_real_ssh_connections'] = True
                results['source_ipv6_prefix_after_reload'] = state['source_ipv6_prefix_length']
                moved = replace(prefix_changed, port=unused_port())
                reload(moved)
                results['checks']['bind_change_keeps_both_connections'] = True
                with socket.socket() as old:
                    old.settimeout(.2)
                    if old.connect_ex(('127.0.0.1', settings.port)) == 0:
                        raise AssertionError('Old listener still accepts after committed bind change')
                results['checks']['old_listener_closed_after_successful_bind'] = True

                def fresh_login():
                    result = sp.run([*common, '-p', str(moved.port), account.pw_name + '@127.0.0.1', 'printf FRESH'],
                                    capture_output=True, timeout=15)
                    if result.returncode or result.stdout != b'FRESH':
                        raise AssertionError('Fresh login failed: ' + result.stderr.decode(errors='replace'))
                fresh_login()
                with socket.socket() as occupied:
                    occupied.bind(('127.0.0.1', 0))
                    occupied.listen()
                    reload(replace(moved, port=occupied.getsockname()[1]), expected_error=True)
                    fresh_login()
                results['checks']['failed_bind_keeps_existing_and_new_logins'] = True

                previous = state['reload_seq']
                active.write_bytes(b'[invalid')
                os.kill(supervisor.pid, signal.SIGHUP)
                state = wait_status(directory / 'status.json', supervisor, previous)
                if not state['reload_error']:
                    raise AssertionError('Invalid configuration was accepted')
                fresh_login()
                for ident, (process, _) in enumerate(clients):
                    send_line(process, f'INVALID_CONFIG_SURVIVED_{ident}')
                results['checks']['invalid_config_keeps_previous_sealed_child_settings'] = True

                (directory / 'fail-next-spawn').touch()
                rejected = sp.run([*common, '-p', str(moved.port), account.pw_name + '@127.0.0.1', 'true'],
                                  capture_output=True, timeout=15)
                if rejected.returncode != 255 or (directory / 'fail-next-spawn').exists():
                    raise AssertionError('Injected spawn failure did not reject exactly its new connection')
                for ident, (process, _) in enumerate(clients):
                    send_line(process, f'SPAWN_FAILURE_SURVIVED_{ident}')
                fresh_login()
                results['checks']['one_spawn_failure_keeps_existing_and_later_logins'] = True
                results['checks']['supervisor_pid_and_starttime_unchanged'] = identity
                if memory_connections:
                    # Let completed one-shot brokers be reaped before expanding
                    # the two continuing sessions to the bounded sample count.
                    deadline = time.monotonic() + 5
                    while len(direct_children(supervisor.pid)) != 2:
                        if time.monotonic() > deadline:
                            raise AssertionError('Completed one-shot brokers were not reaped')
                        time.sleep(.05)
                    for ident in range(2, memory_connections):
                        error_log = (directory / f'client-{ident}.log').open('wb')
                        process = sp.Popen([*common, '-p', str(moved.port), account.pw_name + '@127.0.0.1',
                                            'while IFS= read -r line; do printf "%s\\n" "$line"; done'],
                                           stdin=sp.PIPE, stdout=sp.PIPE, stderr=error_log)
                        clients.append((process, error_log))
                        send_line(process, f'MEMORY_SAMPLE_{ident}')
                    for ident, (process, _) in enumerate(clients):
                        send_line(process, f'MEMORY_HELD_{ident}')
                    results['memory_sample'] = memory_sample(supervisor.pid, memory_connections)
                results['status'] = 'passed'
            finally:
                for process, error_log in clients:
                    try:
                        if process.stdin:
                            process.stdin.close()
                        process.wait(timeout=5)
                    except (OSError, sp.TimeoutExpired):
                        process.kill()
                        process.wait()
                    if process.stdout:
                        process.stdout.close()
                    error_log.close()
                supervisor.terminate()
                try:
                    supervisor.wait(timeout=5)
                except sp.TimeoutExpired:
                    supervisor.kill()
                    supervisor.wait()
                log.flush()
                results['supervisor_log'] = (directory / 'supervisor.log').read_text(errors='replace')
                results['client_logs'] = {path.name: path.read_text(errors='replace')
                                          for path in directory.glob('client-*.log')}
                output.parent.mkdir(parents=True, exist_ok=True)
                output.write_text(json.dumps(results, indent=2) + '\n')
    return results


def summary(result):
    value = {key: item for key, item in result.items()
             if not key.endswith('_log') and key not in ('client_logs', 'memory_sample')}
    if 'memory_sample' in result:
        value['memory_sample'] = {key: item for key, item in result['memory_sample'].items() if key != 'entries'}
    return value


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--library', type=Path)
    parser.add_argument('--package', type=Path)
    parser.add_argument('--output', type=Path, default=ROOT / 'test-results/managed-listener-smoke.json')
    parser.add_argument('--memory-connections', type=int, choices=(0, 8, 16), default=16,
                        help='Bounded authenticated-connection memory sample; 0 skips it (default: 16)')
    parser.add_argument('--fixture-supervisor', type=Path, help=argparse.SUPPRESS)
    parser.add_argument('--fixture-broker', type=Path, help=argparse.SUPPRESS)
    parser.add_argument('--connection', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--settings-fd', type=int, help=argparse.SUPPRESS)
    parser.add_argument('--status-fd', type=int, help=argparse.SUPPRESS)
    parser.add_argument('--preamble-fd', type=int, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.fixture_supervisor or args.fixture_broker:
        fixture(args)
    elif args.library:
        result = run(args.library.resolve(), args.output.resolve(), args.memory_connections)
        print(json.dumps(summary(result), indent=2))
    else:
        package = args.package or ROOT / 'vendor' / ('libsshhs-server1_' + json.loads(
            (ROOT / 'vendor/native-build.json').read_text())['version'] + '_amd64.deb')
        with tempfile.TemporaryDirectory(prefix='.hotstone-managed-deb-', dir=pwd.getpwuid(os.getuid()).pw_dir) as directory:
            sp.run(['dpkg-deb', '-x', str(package), directory], check=True)
            result = run(Path(directory) / 'usr/lib/x86_64-linux-gnu/libsshhs_server.so.1', args.output.resolve(), args.memory_connections)
            result['native_package_sha256'] = hashlib.sha256(package.read_bytes()).hexdigest()
            args.output.write_text(json.dumps(result, indent=2) + '\n')
            print(json.dumps(summary(result), indent=2))
