"""Short-lived loopback acceptance check using the production root broker.

No authentication, UID, seccomp, PAM or logind check is bypassed. The only
override is a private temporary public login key and host-key copy. The test
identity is never written to the public listener's authorized-key snapshot.
"""
from contextlib import contextmanager
import os
import json
from pathlib import Path
import pwd
import secrets
import signal
import socket
import sqlite3
import stat
import subprocess
import sys
import threading

from cryptography.hazmat.primitives import serialization

from login_keys import public_line
from server_keys import load_host, trusted_file
from setup_account import public_key
from setup_system import write

HERE = Path(__file__).resolve().parent
PAM_POLICY = Path('/etc/pam.d/hotstone-login')
RUNTIME = Path('/run/hotstone-login')


def prepare_runtime():
    """Prepare the same private evidence base on a first install, before service start.

    Existing paths are checked, never repaired or followed. Production session
    monitors still create and validate their own evidence after PAM/logind.
    """
    if os.geteuid() != 0:
        raise PermissionError('Production probe runtime directory requires root')
    for parent in (RUNTIME.parent, *RUNTIME.parent.parents):
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise PermissionError('Untrusted production probe runtime parent')
    try:
        RUNTIME.mkdir(mode=0o700)
    except FileExistsError:
        pass
    info = RUNTIME.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
        raise PermissionError('Untrusted production probe runtime directory')


def prerequisites(account):
    if os.geteuid() != 0:
        raise PermissionError('The production-path self-test requires root')
    if not Path('/run/systemd/system').is_dir():
        raise RuntimeError('The production-path self-test requires the live systemd target')
    try:
        parser = pwd.getpwnam('hotstone-transport')
    except KeyError:
        raise RuntimeError('Install/configure the HotStone package before the production-path check; the transport identity is missing') from None
    if (parser.pw_uid in (0, account.pw_uid) or parser.pw_gid == 0
            or parser.pw_shell not in ('/usr/sbin/nologin', '/sbin/nologin')):
        raise PermissionError('The production transport identity is not safely separated')
    try:
        trusted_file(PAM_POLICY)
    except FileNotFoundError:
        raise RuntimeError('Install/configure the HotStone package before the production-path check; its PAM policy is missing') from None


def stop_child(process):
    if process.poll() is not None:
        process.wait()
        return
    # Each probe broker owns this newly created process group. Session monitors
    # use their production disconnect/cleanup policy, not a blanket scope kill.
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait(timeout=3)


@contextmanager
def listener(directory, settings_file, library):
    """Only a loopback socket; every child takes the real privileged branch."""
    children, failures = [], []
    stop = threading.Event()
    # A new POSIX session alone still belongs to the installer's logind scope.
    # Move only the disposable broker to a system scope. The installer remains
    # in the authenticated SSH process tree and PAM must create its own session.
    command = ['/usr/bin/systemd-run', '--scope', '--quiet', '--collect', '--slice=system.slice', '--',
               sys.executable, '-I', '-B', str(HERE / 'login_server.py'),
               '--connection', '--settings', str(settings_file), '--library', str(library),
               '--probe-key-directory', str(directory)]
    environment = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8',
                   'INVOCATION_ID': secrets.token_hex(16)}
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(('127.0.0.1', 0))
        sock.listen(4)
        sock.settimeout(.1)
        log_fd = os.open(directory / 'broker.log', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(log_fd, 'wb') as log:
            def accept():
                try:
                    while not stop.is_set():
                        try:
                            conn, peer = sock.accept()
                        except TimeoutError:
                            continue
                        with conn:
                            if peer[0] != '127.0.0.1' or len(children) >= 16:
                                continue
                            children.append(subprocess.Popen(command, stdin=conn,
                                stdout=subprocess.DEVNULL, stderr=log, close_fds=True,
                                start_new_session=True, cwd='/', env=environment))
                except Exception as error:
                    failures.append(error)
                    stop.set()
            thread = threading.Thread(target=accept, name='hotstone-production-probe')
            thread.start()
            try:
                yield sock.getsockname()[1]
                if failures:
                    raise RuntimeError('Production probe broker failed to start') from failures[0]
            finally:
                stop.set()
                thread.join(timeout=3)
                cleanup_errors = []
                for child in children:
                    try:
                        stop_child(child)
                    except (OSError, subprocess.SubprocessError) as error:
                        cleanup_errors.append(error)
                if thread.is_alive():
                    raise RuntimeError('Production probe listener did not stop')
                if cleanup_errors:
                    raise RuntimeError('Production probe broker cleanup did not complete') from cleanup_errors[0]


def check(stage, settings, library, as_user):
    account = settings.validate()
    prerequisites(account)
    from pam_session import validate_pam_policy, snapshot_login_history, verify_login_history
    validate_pam_policy()
    history = snapshot_login_history()
    prepare_runtime()
    work = stage / 'user'
    # This operation writes only as the selected user; root never follows a
    # path controlled by that account to read a private key or create a file.
    result = as_user(account, 'setup_probe.py', ['--prepare', work], capture=True, cancellable=True)
    login = public_key(result.stdout)
    host = load_host(stage / 'root-host-key')
    directory = stage / 'production-probe'
    directory.mkdir(mode=0o700)
    try:
        write(directory / 'host_ed25519', trusted_file(stage / 'root-host-key', private=True), 0o600)
        write(directory / 'authorized_key.json', json.dumps({'schema': 1, 'user': account.pw_name,
              'public_key': public_line(login).decode().strip()}).encode(), 0o600)
        settings_file = stage / 'probe-settings.toml'
        # This file was created by root, and carries no test-mode/PAM bypass flag.
        trusted_file(settings_file)
        host_public = host.public_key().public_bytes(serialization.Encoding.OpenSSH,
                                                     serialization.PublicFormat.OpenSSH)
        with listener(directory, settings_file, library) as port:
            as_user(account, 'setup_probe.py', ['--production-client', work, settings_file, str(port)],
                    data=host_public + b'\n', cancellable=True)
        history_record = verify_login_history(history, user=account.pw_name, rhost='127.0.0.1')
    except (OSError, RuntimeError, sqlite3.Error, subprocess.SubprocessError) as error:
        detail = ''
        log = directory / 'broker.log'
        if log.exists():
            with log.open('rb') as stream:
                stream.seek(max(0, log.stat().st_size - 3000))
                detail = stream.read(3000).decode('utf-8', 'replace')
        raise RuntimeError('Production login test failed (broker/transport/PAM/logind/session). '
                           'OpenSSH was not disabled. ' + str(error) + '\n' + detail) from error
    finally:
        # Secret material is temporary even when the outer transaction journal
        # is deliberately retained for recovery.
        (directory / 'host_ed25519').unlink(missing_ok=True)
        (directory / 'authorized_key.json').unlink(missing_ok=True)
    return {'path': 'production', 'pam': True, 'transport_sandbox': True,
            'session_scope': True, 'host_key': True, 'negative_authentication': True,
            'pty': True, 'sftp': bool(settings.sftp), 'login_history': history_record}
