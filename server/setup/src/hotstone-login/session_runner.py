"""Privileged PAM monitor for one independently authenticated SSH channel.

Receives its fixed launch specification through an inherited private pipe.
Only its child changes to the target identity and executes the requested command.
"""
from contextlib import ExitStack, nullcontext
import errno
import fcntl
import json
import os
from pathlib import Path
import pwd
import re
import signal
import select
import sys
import termios
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from pam_session import PamSession, LoginAccounting
from session_evidence import publish


def load_spec(fd):
    with os.fdopen(fd, 'rb') as stream:
        value = stream.read(65537)
    if len(value) > 65536:
        raise ValueError('Session launch specification too large')
    spec = json.loads(value)
    account = pwd.getpwnam(spec['user'])
    if (account.pw_uid == 0 or account.pw_uid != spec['uid'] or account.pw_gid != spec['gid']
            or account.pw_shell != spec['shell'] or account.pw_dir != spec['home']):
        raise PermissionError('Login identity changed before session launch')
    executable = spec['executable']
    shell = executable == account.pw_shell
    sftp = executable == '/usr/bin/python3' and spec['argv'] == [
        '/usr/bin/python3', '-I', '-B', str(HERE / 'sftp_service.py')]
    if not shell and not sftp:
        raise PermissionError('Unexpected authenticated session executable')
    if not isinstance(spec['argv'], list) or not spec['argv'] or any(
            not isinstance(v, str) or '\x00' in v for v in spec['argv']):
        raise ValueError('Invalid session argument list')
    return spec, account


def reset_oom_score():
    """Do not let the network broker's +500 victim preference reach user jobs."""
    Path('/proc/self/oom_score_adj').write_text('0\n')


def session_environment(spec, account, pam_env, tty):
    """PAM's new session metadata replaces any pre-existing user runtime data."""
    env = dict(spec['env'])
    env.update(pam_env)
    # Identity and SSH peer metadata originate in the independently verifying
    # broker; PAM runtime/session/bus values originate in this new PAM session.
    env.update(HOME=account.pw_dir, USER=account.pw_name, LOGNAME=account.pw_name,
               SHELL=account.pw_shell,
               PATH='/usr/local/bin:/usr/bin:/bin:/usr/local/sbin:/usr/sbin:/sbin')
    for key in ('SSH_CONNECTION', 'SSH_CLIENT', 'TERM'):
        if key in spec['env']:
            env[key] = spec['env'][key]
        else:
            env.pop(key, None)
    if tty is not None:
        env['SSH_TTY'] = tty
    else:
        env.pop('SSH_TTY', None)
    return env


def _close_other_descriptors(keep):
    # Enumerating our own descriptors also closes ones above a subsequently
    # lowered PAM RLIMIT_NOFILE. The directory fd is closed before this loop.
    for name in os.listdir('/proc/self/fd'):
        fd = int(name)
        if fd > 2 and fd not in keep:
            try:
                os.close(fd)
            except OSError as error:
                if error.errno != errno.EBADF:  # The directory iterator's own fd.
                    raise


def _wait_ready(fd, is_closing, timeout=10.0):
    deadline = time.monotonic() + timeout
    while True:
        if is_closing():
            raise ConnectionAbortedError('SSH connection ended before session registration')
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('Session child did not reach the registration barrier')
        if select.select([fd], [], [], min(.1, remaining))[0]:
            if os.read(fd, 1) != b'R':
                raise RuntimeError('Session child failed before login registration')
            return


def _unreaped_child_cleanup(pid):
    """Terminate/reap only our own fork child, never a detached process group."""
    if pid is None:
        return
    while True:
        try:
            ended, _ = os.waitpid(pid, os.WNOHANG)
            if ended:
                return
            break
        except InterruptedError:
            continue
        except ChildProcessError:
            return
    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    while True:
        try:
            os.waitpid(pid, 0)
            return
        except InterruptedError:
            continue
        except ChildProcessError:
            return


def run(spec, account):
    if os.getuid() != 0:
        raise PermissionError('The PAM monitor requires root')
    tty = os.ttyname(0) if os.isatty(0) else None
    if tty is not None:
        if not re.fullmatch(r'/dev/pts/[0-9]+', tty):
            raise PermissionError('Unexpected login terminal')
        os.fchown(0, account.pw_uid, account.pw_gid)
        os.fchmod(0, 0o600)
    record = None
    child = None
    closing = False
    reaped = False
    descriptors = set()

    def close_fd(fd):
        if fd in descriptors:
            descriptors.remove(fd)
            os.close(fd)

    def cleanup_child():
        # A registered ExitStack callback runs before PAM teardown, so an
        # unreleased child cannot be left in a closing/abandoned login scope.
        errors = []
        for fd in list(descriptors):
            try:
                close_fd(fd)
            except OSError as error:
                errors.append(error)
        if not reaped:
            _unreaped_child_cleanup(child)
        if errors:
            raise errors[0]

    def disconnect(signum, _frame):
        nonlocal closing
        closing = True
        if child:
            try:
                # Signal the foreground session leader, never the entire PAM
                # scope containing intentionally detached tmux/nohup work.
                os.kill(child, signal.SIGHUP)
            except ProcessLookupError:
                pass

    signal.signal(signal.SIGHUP, disconnect)
    signal.signal(signal.SIGTERM, disconnect)
    status = 255 << 8
    try:
        with ExitStack() as cleanup:
            pam = cleanup.enter_context(PamSession(account.pw_name, rhost=spec['peer'], tty=tty))
            cleanup.callback(cleanup_child)
            pam_env = pam.environment()
            cgroup = Path('/proc/self/cgroup').read_text()
            session_id = pam_env.get('XDG_SESSION_ID')
            if (not session_id or not re.search(
                    r'/session-' + re.escape(session_id) + r'\.scope(?:/|$)', cgroup, re.M)):
                raise PermissionError('PAM did not establish a separate logind session scope')
            env = session_environment(spec, account, pam_env, tty)
            record = publish(spec)
            if closing:
                raise ConnectionAbortedError('SSH connection ended before session start')
            ready_read, ready_write = os.pipe2(os.O_CLOEXEC)
            descriptors.update((ready_read, ready_write))
            gate_read, gate_write = os.pipe2(os.O_CLOEXEC)
            descriptors.update((gate_read, gate_write))
            child = os.fork()
            if child == 0:
                try:
                    close_fd(ready_read)
                    close_fd(gate_write)
                    signal.signal(signal.SIGHUP, signal.SIG_DFL)
                    signal.signal(signal.SIGTERM, signal.SIG_DFL)
                    os.setsid()
                    if tty:
                        fcntl.ioctl(0, termios.TIOCSCTTY, 0)
                    os.initgroups(account.pw_name, account.pw_gid)
                    os.setresgid(account.pw_gid, account.pw_gid, account.pw_gid)
                    os.setresuid(account.pw_uid, account.pw_uid, account.pw_uid)
                    os.chdir(account.pw_dir)
                    _close_other_descriptors({ready_write, gate_read})
                    # The target identity is established, but no user code can
                    # run until root has successfully published login records.
                    os.write(ready_write, b'R')
                    close_fd(ready_write)
                    allowed = os.read(gate_read, 1)
                    close_fd(gate_read)
                    if allowed != b'G' or closing:
                        raise PermissionError('Session launch was not authorized by its monitor')
                    os.execve(spec['executable'], spec['argv'], env)
                except BaseException:
                    try:
                        if ready_write in descriptors:
                            os.write(ready_write, b'E')
                    except OSError:
                        pass
                    os._exit(126)
            close_fd(ready_write)
            close_fd(gate_read)
            _wait_ready(ready_read, lambda: closing)
            close_fd(ready_read)
            with LoginAccounting(account.pw_name, tty, child, spec['peer']) if tty else nullcontext():
                if closing:
                    raise ConnectionAbortedError('SSH connection ended before command release')
                os.write(gate_write, b'G')
                close_fd(gate_write)
                while True:
                    try:
                        _, status = os.waitpid(child, 0)
                        reaped = True
                        break
                    except InterruptedError:
                        continue
    finally:
        # Close the gate first: an unreleased child must never survive to exec.
        cleanup_child()
        if record is not None:
            record.unlink(missing_ok=True)
    if os.WIFSIGNALED(status):
        signum = os.WTERMSIG(status)
        if signum not in (signal.SIGKILL, signal.SIGSTOP):
            signal.signal(signum, signal.SIG_DFL)
        os.kill(os.getpid(), signum)
        return 255
    return os.waitstatus_to_exitcode(status)


if __name__ == '__main__':
    try:
        if os.getuid() != 0:
            raise PermissionError('PAM session monitor requires root')
        reset_oom_score()
        spec, account = load_spec(int(sys.argv[1]))
        sys.exit(run(spec, account))
    except Exception as error:
        print(json.dumps({'event': 'session_denied', 'reason': type(error).__name__,
                          'detail': str(error)}, ensure_ascii=True), file=sys.stderr)
        sys.exit(126)
