"""Socket-activated admission controller and independently authenticating broker."""
import argparse
import base64
import ctypes
from contextlib import closing
import ipaddress
import json
import os
from pathlib import Path
import pwd
import socket
import subprocess as sp
import sys
import sysconfig
import time
import uuid

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from auth_guard import AuthGuard, raw_public
from login_keys import check_login_mode, login_bytes
from setup_config import STATE
from broker_protocol import BOOTSTRAP, FAILURE, receive, send
from channel import Channel, wait_channels
from hotstone_logind import channel_event, environment
from pam_session import check_account
from server_keys import load_host, load_login_for_user, trusted_file
from setup_config import ACTIVE, Settings, effective_settings
from preauth import MAX_PREFIX, Replay
from runtime_identity import RuntimeLease
from listener_runtime import ListenerSupervisor, read_snapshot

DEFAULT_LIBRARY = Path('/usr/lib') / sysconfig.get_config_var('MULTIARCH') / 'libsshhs_server.so.1'
SERVICE = 'hotstone-login.service'


def log(event, **fields):
    try:
        print(json.dumps({'event': event, **fields}, ensure_ascii=True, separators=(',', ':')), file=sys.stderr, flush=True)
    except OSError:
        pass


def launch_session(spec, argv, executable, account, env, stdin, stdout, stderr):
    read_fd, write_fd = os.pipe()
    payload = json.dumps({**spec, 'executable': executable, 'argv': argv, 'env': env,
                          'uid': account.pw_uid, 'gid': account.pw_gid,
                          'home': account.pw_dir, 'shell': account.pw_shell}).encode()
    if len(payload) > 65536:
        os.close(read_fd)
        os.close(write_fd)
        raise ValueError('Session launch specification is too large')
    try:
        process = sp.Popen([sys.executable, '-I', '-B', HERE / 'session_runner.py', str(read_fd)],
                           stdin=stdin, stdout=stdout, stderr=stderr, pass_fds=(read_fd,),
                           start_new_session=True, bufsize=0, cwd='/',
                           env={'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8'})
    except BaseException:
        os.close(write_fd)
        raise
    finally:
        os.close(read_fd)
    try:
        with os.fdopen(write_fd, 'wb') as stream:
            stream.write(payload)
    except BaseException:
        process.terminate()
        process.wait(timeout=5)
        raise
    return process


def serve_connection(conn, settings, library, *, status_fd=None, test_identity=None, probe_keys=None, preamble=b''):
    """The test-only injection is a Python API, never a production CLI option.

    It is accepted only as a non-root existing user on loopback; tests cannot
    claim to have exercised UID transitions, PAM or logind through this branch.
    """
    Replay(preamble)  # Reject corrupt/incomplete inherited prefixes before any worker.
    test_mode = test_identity is not None
    peer = ipaddress.ip_address(conn.getpeername()[0].split('%')[0])
    if probe_keys is not None and (test_mode or os.getuid() != 0 or not peer.is_loopback):
        raise PermissionError('Production probe identities require root and loopback without a test bypass')
    if test_mode:
        if os.getuid() == 0 or not peer.is_loopback:
            raise PermissionError('Unprivileged protocol test must remain on loopback')
        host_key, login_key, account = test_identity[:3]
        if account.pw_uid != os.getuid():
            raise PermissionError('Protocol test must use the current account')
        worker_options = {}
        account_policy = lambda: None
    else:
        if os.getuid() != 0:
            raise PermissionError('Privileged login broker must be root')
        account = settings.validate()
        if probe_keys is None:
            host_key, login_key = load_host(), load_login_for_user(account.pw_name)
        else:
            directory = Path(probe_keys)
            # Only these fixed staged identities differ from the production
            # path. PAM, transport UID, seccomp and session launch stay intact.
            host_key = load_host(directory / 'host_ed25519')
            login_key = load_login_for_user(account.pw_name, directory / 'authorized_key.json')
        parser_account = pwd.getpwnam('hotstone-transport')
        if parser_account.pw_uid in (0, account.pw_uid):
            raise PermissionError('A separate transport identity is required')
        worker_options = dict(user=parser_account.pw_uid, group=parser_account.pw_gid, extra_groups=[])
        account_policy = lambda: check_account(account.pw_name, rhost=str(peer))
    spec = {'connection': uuid.uuid4().hex, 'user': account.pw_name, 'uid': account.pw_uid,
            'peer': str(peer), 'boot': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
            'usec': time.monotonic_ns() // 1000, 'invocation': os.environ.get('INVOCATION_ID', '')}
    check_login_mode(login_key, settings.require_fido2)
    sk = login_key if settings.require_fido2 else None
    guard = AuthGuard(account.pw_name, login_bytes(login_key), host_key, account_policy,
                      timeout=settings.auth_timeout, security_key=sk,
                      counter_directory=(test_identity[3] if test_mode and sk else STATE))
    env = environment(conn, account)
    host = raw_public(host_key.public_key())
    channels = {}
    parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    process = None
    parent.settimeout(settings.auth_timeout)
    try:
        process = sp.Popen([sys.executable, '-I', '-B', HERE / 'transport_worker.py', str(child.fileno())],
                           stdin=conn, stdout=sp.DEVNULL, stderr=None, pass_fds=(child.fileno(),),
                           cwd='/', env={'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8', 'OPENSSL_CONF': '/dev/null'},
                           **worker_options)
        child.close()
        send(parent, BOOTSTRAP, data=json.dumps({'user': account.pw_name,
             'host': base64.b64encode(host).decode(), 'login': base64.b64encode(login_bytes(login_key)).decode(),
             'sk_application': sk.application.decode('ascii') if sk else None,
             'library': str(library), 'timeout': settings.auth_timeout,
             'preamble': base64.b64encode(preamble).decode()}).encode())
        def factory():
            if len(channels) >= settings.max_channels:
                raise PermissionError('Independent broker channel limit reached')
            if test_mode:
                return Channel()
            return Channel(launcher=lambda *args: launch_session(spec, *args))
        while True:
            guard.check_deadline()
            if not guard.authenticated:
                parent.settimeout(max(.01, guard.deadline - time.monotonic()))
            kind, ident, data = receive(parent)
            if kind == 52:
                if data:
                    raise ValueError('Exchange challenge request must be empty')
                result = guard.challenge()
            elif kind == 53:
                result = guard.sign_exchange(data)
            elif kind == 12:
                result = guard.counter_hint(data)
            elif kind == 54:
                result = guard.authenticate(data)
                parent.settimeout(None)
                log('auth_success', connection=spec['connection'], user=account.pw_name, source=str(peer))
                if status_fd is not None:
                    os.write(status_fd, b'A')
                    os.close(status_fd)
                    status_fd = None
            else:
                guard.require_session()
                if kind == 18:
                    result = wait_channels(conn, channels, bool(ident))
                elif kind in (14, 17, 31, 32, 33, 34, 35):
                    result = channel_event(channels, kind, ident, data, account, env, host, settings, factory)
                else:
                    raise PermissionError('Unexpected session operation')
            send(parent, kind, ident, result)
    except EOFError:
        log('connection_end' if guard.authenticated else 'auth_failure', connection=spec['connection'],
            user=account.pw_name, source=str(peer), reason='peer_closed')
    except Exception as error:
        log('connection_end' if guard.authenticated else 'auth_failure', connection=spec['connection'],
            user=account.pw_name, source=str(peer), reason=type(error).__name__, detail=str(error))
        try:
            send(parent, FAILURE)
        except OSError:
            pass
    finally:
        for channel in channels.values():
            channel.close()
        parent.close()
        child.close()
        if status_fd is not None:
            os.close(status_fd)
        if process:
            try:
                process.wait(timeout=2)
            except sp.TimeoutExpired:
                process.kill()
                process.wait()
    return guard.authenticated


def supervise(listener, settings, args):
    """Compatibility for an already activated old socket during migration."""
    ListenerSupervisor(args, settings.dump(), listener=listener, managed=False).run()


def broker_oom_score():
    """Protect the supervisor relative to network workers, not to user jobs."""
    Path('/proc/self/oom_score_adj').write_text('500\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--settings', type=Path, default=ACTIVE)
    parser.add_argument('--library', type=Path, default=DEFAULT_LIBRARY)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--connection', action='store_true')
    mode.add_argument('--managed-listener', action='store_true')
    parser.add_argument('--status-fd', type=int)
    parser.add_argument('--settings-fd', type=int)
    parser.add_argument('--preamble-fd', type=int)
    parser.add_argument('--probe-key-directory', type=Path)
    args = parser.parse_args()
    if os.getuid() != 0:
        raise PermissionError('HotStone system listener requires root')
    os.umask(0o077)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(4, 0, 0, 0, 0):
        raise OSError('Cannot disable broker dumpability')
    if not args.connection and any(value is not None for value in
                                   (args.status_fd, args.settings_fd, args.preamble_fd, args.probe_key_directory)):
        raise ValueError('Inherited broker descriptors and probe identities require --connection')
    data = read_snapshot(args.settings_fd) if args.settings_fd is not None else trusted_file(
        args.settings, private=args.probe_key_directory is None)
    settings = effective_settings(Settings.from_bytes(data))
    if args.connection:
        broker_oom_score()
        with closing(RuntimeLease.acquire()), socket.socket(fileno=os.dup(0)) as conn:
            null = os.open(os.devnull, os.O_RDWR)
            os.dup2(null, 0)
            os.close(null)
            serve_connection(conn, settings, args.library, status_fd=args.status_fd,
                             probe_keys=args.probe_key_directory,
                             preamble=read_snapshot(args.preamble_fd, maximum=MAX_PREFIX)
                             if args.preamble_fd is not None else b'')
    elif args.managed_listener:
        ListenerSupervisor(args, data).run()
    else:
        if os.environ.get('LISTEN_PID') != str(os.getpid()) or os.environ.get('LISTEN_FDS') != '1':
            raise PermissionError('Use the configured systemd socket activation')
        with socket.socket(fileno=3) as listener:
            supervise(listener, settings, args)


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        log('server_error', reason=type(error).__name__, detail=str(error))
        sys.exit(1)
