"""Session release ordering, using fake PAM and isolated ordinary-user children.

No test changes accounts, runs a real PAM stack, or writes system login records.
The subprocess fixtures exercise real fork/PTY/pipe/exec/cleanup behavior; they
do not establish or claim evidence for a privileged UID transition or logind.
"""
import errno
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / "src" / "hotstone-login"
sys.path.insert(0, str(SOURCE))
import session_runner as runner


class SessionEnvironmentTests(unittest.TestCase):
    def setUp(self):
        self.account = SimpleNamespace(pw_name="alice", pw_dir="/home/alice", pw_shell="/bin/bash")
        self.spec = {"env": {
            "HOME": "/old", "USER": "old", "LOGNAME": "old", "SHELL": "/old",
            "PATH": "/old", "SSH_TTY": "/dev/pts/999",
            "SSH_CONNECTION": "192.0.2.1 2222 192.0.2.2 22",
            "SSH_CLIENT": "192.0.2.1 2222 22", "TERM": "xterm-256color",
            "XDG_SESSION_ID": "old", "XDG_RUNTIME_DIR": "/old/runtime",
            "DBUS_SESSION_BUS_ADDRESS": "unix:path=/old/bus", "LANG": "C.UTF-8",
        }}

    def test_pam_session_metadata_wins_but_broker_identity_and_peer_remain_authoritative(self):
        pam = {
            "XDG_SESSION_ID": "c42", "XDG_RUNTIME_DIR": "/run/user/1000",
            "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus", "LANG": "de_DE.UTF-8",
            "HOME": "/injected", "USER": "root", "LOGNAME": "root", "SHELL": "/bin/false",
            "PATH": "/injected", "SSH_CONNECTION": "injected", "SSH_CLIENT": "injected", "TERM": "bad",
        }
        env = runner.session_environment(self.spec, self.account, pam, "/dev/pts/10")
        for key in ("XDG_SESSION_ID", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS", "LANG"):
            self.assertEqual(env[key], pam[key])
        self.assertEqual(env["HOME"], "/home/alice")
        self.assertEqual(env["USER"], "alice")
        self.assertEqual(env["LOGNAME"], "alice")
        self.assertEqual(env["SHELL"], "/bin/bash")
        self.assertEqual(env["PATH"], "/usr/local/bin:/usr/bin:/bin:/usr/local/sbin:/usr/sbin:/sbin")
        for key in ("SSH_CONNECTION", "SSH_CLIENT", "TERM"):
            self.assertEqual(env[key], self.spec["env"][key])
        self.assertEqual(env["SSH_TTY"], "/dev/pts/10")
        self.assertEqual(self.spec["env"]["XDG_SESSION_ID"], "old")

    def test_nonterminal_session_does_not_inherit_stale_tty_or_missing_peer_fields(self):
        self.spec["env"].pop("TERM")
        self.spec["env"].pop("SSH_CLIENT")
        env = runner.session_environment(self.spec, self.account, {"TERM": "bad", "SSH_CLIENT": "bad"}, None)
        self.assertNotIn("SSH_TTY", env)
        self.assertNotIn("TERM", env)
        self.assertNotIn("SSH_CLIENT", env)

    def test_monitor_requires_root_before_touching_terminal_or_pam(self):
        with patch.object(runner.os, "getuid", return_value=1000), patch.object(runner, "PamSession") as pam:
            with self.assertRaises(PermissionError):
                runner.run(self.spec, self.account)
            pam.assert_not_called()


class SessionBarrierTests(unittest.TestCase):
    def test_readiness_accepts_only_ready_marker(self):
        for data in (b"R", b"E", b""):
            with self.subTest(data=data):
                read, write = os.pipe()
                try:
                    if data:
                        os.write(write, data)
                    os.close(write)
                    write = None
                    if data == b"R":
                        runner._wait_ready(read, lambda: False, .1)
                    else:
                        with self.assertRaises(RuntimeError):
                            runner._wait_ready(read, lambda: False, .1)
                finally:
                    os.close(read)
                    if write is not None:
                        os.close(write)

    def test_readiness_has_deadline_and_disconnect_cancellation(self):
        read, write = os.pipe()
        try:
            with self.assertRaises(TimeoutError):
                runner._wait_ready(read, lambda: False, .01)
            with self.assertRaises(ConnectionAbortedError):
                runner._wait_ready(read, lambda: True, 1)
        finally:
            os.close(read)
            os.close(write)

    def test_cleanup_retries_interruption_and_reaps_only_exact_owned_child(self):
        with patch.object(runner.os, "waitpid", side_effect=[InterruptedError(), (0, 0), InterruptedError(), (12345, 9)]) as wait:
            with patch.object(runner.os, "kill") as kill, patch.object(runner.os, "killpg") as group:
                runner._unreaped_child_cleanup(12345)
                kill.assert_called_once_with(12345, signal.SIGKILL)
                group.assert_not_called()
                self.assertEqual(wait.call_args_list[-1].args, (12345, 0))

    def test_cleanup_does_not_signal_a_pid_no_longer_our_child(self):
        with patch.object(runner.os, "waitpid", side_effect=ChildProcessError()), patch.object(runner.os, "kill") as kill:
            runner._unreaped_child_cleanup(12345)
            kill.assert_not_called()


PROBE = r'''
import errno, json, os, pwd, signal, sys, time
from pathlib import Path
from types import SimpleNamespace
sys.path.insert(0, sys.argv[1])
import session_runner as runner
base, mode = Path(sys.argv[2]), sys.argv[3]
uid, gid = os.getuid(), os.getgid()
account = SimpleNamespace(pw_name=pwd.getpwuid(uid).pw_name, pw_uid=uid, pw_gid=gid,
                          pw_dir=str(base), pw_shell=sys.executable)
events = []
record, marker, registered = (base / name for name in ('evidence.json', 'command.json', 'registered'))
original_read_text = Path.read_text

def read_text(path, *args, **kwargs):
    if str(path) == '/proc/self/cgroup':
        session = 'other' if mode == 'wrong_scope' else 'fixture'
        return '0::/user.slice/user-1000.slice/session-' + session + '.scope\n'
    return original_read_text(path, *args, **kwargs)

Path.read_text = read_text
runner.os.getuid = lambda: 0  # Only the gate is simulated; the OS identity remains unprivileged.
def initgroups(*args):
    if mode == 'child_setup_failure':
        raise PermissionError('fixture cannot initialize groups')
runner.os.initgroups = initgroups

class FakePam:
    def __init__(self, user, **kwargs):
        events.append('pam_construct')
    def __enter__(self):
        events.append('pam_open')
        return self
    def environment(self):
        return {'XDG_SESSION_ID': 'fixture', 'XDG_RUNTIME_DIR': str(base / 'pam-runtime'),
                'DBUS_SESSION_BUS_ADDRESS': 'unix:path=' + str(base / 'pam-bus')}
    def __exit__(self, kind, value, tb):
        try:
            result = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            events.append('all_children_reaped_before_pam_close')
        else:
            events.append('child_remained_at_pam_close:' + repr(result))
        events.append('pam_close')

class FakeAccounting:
    def __init__(self, user, tty, pid, peer):
        self.pid = pid
        events.append('account_construct')
    def __enter__(self):
        events.append('account_open')
        # A real exec must remain behind the pipe gate even while this is slow.
        time.sleep(.04)
        if marker.exists():
            raise AssertionError('User command ran before account registration')
        if mode == 'account_failure':
            raise OSError(errno.ENOSPC, 'fixture login database write failure')
        registered.write_text(str(self.pid))
        if mode == 'disconnect_before_release':
            os.kill(os.getpid(), signal.SIGTERM)
        return self
    def __exit__(self, kind, value, tb):
        events.append('account_close')

def publish(spec):
    record.write_text('{}')
    return record

runner.PamSession = FakePam
runner.LoginAccounting = FakeAccounting
runner.publish = publish
original_pipe = os.pipe2
pipe_calls = 0
def pipe(flags):
    global pipe_calls
    pipe_calls += 1
    if mode == 'second_pipe_failure' and pipe_calls == 2:
        raise OSError(errno.EMFILE, 'fixture exhausted descriptors')
    return original_pipe(flags)
runner.os.pipe2 = pipe
if mode == 'fork_failure':
    def fail_fork():
        raise OSError(errno.EAGAIN, 'fixture fork failure')
    runner.os.fork = fail_fork
original_write = os.write
def write(fd, data):
    if mode == 'release_failure' and data == b'G':
        raise OSError(errno.EPIPE, 'fixture release failure')
    return original_write(fd, data)
runner.os.write = write
command = """
import json, os, sys
from pathlib import Path
base = Path(sys.argv[1])
(base / 'command.json').write_text(json.dumps({
    'registered_before_exec': (base / 'registered').exists(),
    'session': os.environ.get('XDG_SESSION_ID'),
    'runtime': os.environ.get('XDG_RUNTIME_DIR'),
    'bus': os.environ.get('DBUS_SESSION_BUS_ADDRESS'),
    'home': os.environ.get('HOME'),
    'user': os.environ.get('USER'),
    'tty': os.environ.get('SSH_TTY'),
}))
sys.exit(7)
"""
spec = {'peer': '192.0.2.10', 'executable': sys.executable,
        'argv': [sys.executable, '-I', '-B', '-c', command, str(base)],
        'env': {'PATH': '/old', 'HOME': '/old', 'XDG_SESSION_ID': 'old',
                'XDG_RUNTIME_DIR': '/old', 'DBUS_SESSION_BUS_ADDRESS': 'old',
                'SSH_CONNECTION': '192.0.2.10 12345 192.0.2.20 22', 'TERM': 'xterm'}}
before = sorted(os.listdir('/proc/self/fd'))
try:
    status = runner.run(spec, account)
    outcome = {'status': status}
except Exception as error:
    outcome = {'error': type(error).__name__, 'detail': str(error)}
after = sorted(os.listdir('/proc/self/fd'))
outcome.update(events=events, evidence_removed=not record.exists(), descriptor_count_unchanged=before == after,
               marker_exists=marker.exists(), marker=json.loads(marker.read_text()) if marker.exists() else None)
print(json.dumps(outcome), flush=True)
'''


@unittest.skipIf(os.getuid() == 0, "isolated barrier fixture requires an existing unprivileged user")
class SessionProcessTests(unittest.TestCase):
    def probe(self, mode):
        with tempfile.TemporaryDirectory(prefix="hotstone-session-barrier-") as temp:
            master, slave = os.openpty()
            try:
                process = subprocess.run([sys.executable, "-I", "-B", "-c", PROBE,
                                          str(SOURCE), temp, mode], stdin=slave,
                                         stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                         text=True, timeout=15, start_new_session=True)
                self.assertEqual(process.returncode, 0, process.stderr)
                observed = json.loads(process.stdout)
                self.assertTrue(observed['evidence_removed'], observed)
                self.assertTrue(observed['descriptor_count_unchanged'], observed)
                self.assertIn('all_children_reaped_before_pam_close', observed['events'], observed)
                self.assertEqual(observed['events'][-1], 'pam_close')
                return observed, temp
            finally:
                os.close(master)
                os.close(slave)

    def test_command_executes_only_after_registration_and_pam_environment_wins(self):
        observed, temp = self.probe('success')
        self.assertEqual(observed['status'], 7)
        marker = observed['marker']
        self.assertTrue(marker['registered_before_exec'])
        self.assertEqual(marker['session'], 'fixture')
        self.assertEqual(marker['runtime'], str(Path(temp) / 'pam-runtime'))
        self.assertEqual(marker['bus'], 'unix:path=' + str(Path(temp) / 'pam-bus'))
        self.assertEqual(marker['home'], temp)
        self.assertRegex(marker['tty'], r'^/dev/pts/[0-9]+$')
        self.assertLess(observed['events'].index('account_close'), observed['events'].index('pam_close'))

    def test_login_database_failure_prevents_exec_and_reaps_child(self):
        observed, _ = self.probe('account_failure')
        self.assertEqual(observed['error'], 'OSError')
        self.assertFalse(observed['marker_exists'])
        self.assertNotIn('account_close', observed['events'])

    def test_child_setup_failure_prevents_exec_and_login_record(self):
        observed, _ = self.probe('child_setup_failure')
        self.assertEqual(observed['error'], 'RuntimeError')
        self.assertFalse(observed['marker_exists'])
        self.assertNotIn('account_open', observed['events'])

    def test_monitor_disconnect_before_release_prevents_exec(self):
        observed, _ = self.probe('disconnect_before_release')
        self.assertEqual(observed['error'], 'ConnectionAbortedError')
        self.assertFalse(observed['marker_exists'])
        self.assertIn('account_close', observed['events'])

    def test_release_pipe_failure_prevents_exec_and_closes_login_record(self):
        observed, _ = self.probe('release_failure')
        self.assertEqual(observed['error'], 'BrokenPipeError')
        self.assertFalse(observed['marker_exists'])
        self.assertIn('account_close', observed['events'])

    def test_fork_failure_closes_private_barrier_descriptors(self):
        observed, _ = self.probe('fork_failure')
        self.assertEqual(observed['error'], 'BlockingIOError')
        self.assertFalse(observed['marker_exists'])
        self.assertNotIn('account_open', observed['events'])

    def test_partial_pipe_creation_failure_closes_remaining_descriptors(self):
        observed, _ = self.probe('second_pipe_failure')
        self.assertEqual(observed['error'], 'OSError')
        self.assertFalse(observed['marker_exists'])
        self.assertNotIn('account_open', observed['events'])

    def test_different_session_scope_is_rejected_before_fork(self):
        observed, _ = self.probe('wrong_scope')
        self.assertEqual(observed['error'], 'PermissionError')
        self.assertFalse(observed['marker_exists'])
        self.assertNotIn('account_open', observed['events'])


if __name__ == '__main__':
    unittest.main()
