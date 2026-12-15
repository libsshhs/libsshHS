"""Exercise the parser sandbox only inside disposable unprivileged processes."""
import errno
import json
import os
from pathlib import Path
import resource
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / "src" / "hotstone-login"
sys.path.insert(0, str(SOURCE))
import transport_sandbox as sandbox


PROBE = r'''
import ctypes as C, errno, fcntl, json, os, resource, select, signal, socket, sys, termios
sys.path.insert(0, sys.argv[1])
import transport_sandbox
left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
fixture, victim = sys.argv[2], int(sys.argv[3])
preopened = os.open(fixture, os.O_WRONLY)
signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
library = C.CDLL(None, use_errno=True)
library.prctl.argtypes = [C.c_int, C.c_ulong, C.c_ulong, C.c_ulong, C.c_ulong]
library.prctl.restype = C.c_int
results = {}
transport_sandbox.install()

def denied(name, operation):
    try:
        value = operation()
    except OSError as error:
        results[name] = {'denied': True, 'errno': error.errno}
    else:
        results[name] = {'denied': False}
        if name == 'fork' and value == 0:
            os._exit(85)

def disable_dumpability_bypass():
    result = library.prctl(4, 1, 0, 0, 0)
    if result < 0:
        raise OSError(C.get_errno(), 'prctl blocked')

denied('open', lambda: os.open(fixture, os.O_RDONLY))
denied('unlink', lambda: os.unlink(fixture))
denied('chmod', lambda: os.chmod(fixture, 0o666))
denied('new_socket', lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM))
denied('fork', os.fork)
denied('exec', lambda: os.execv('/bin/true', ['/bin/true']))
denied('signal', lambda: os.kill(os.getpid(), 0))
denied('identity_change', lambda: os.setuid(os.getuid()))
denied('dumpability_change', disable_dumpability_bypass)
denied('other_process_limit', lambda: resource.prlimit(victim, resource.RLIMIT_NOFILE, (32, 32)))
denied('own_limit_change', lambda: resource.prlimit(0, resource.RLIMIT_NOFILE, (32, 32)))
denied('fcntl_signal_owner', lambda: fcntl.fcntl(left, fcntl.F_SETOWN, victim))
denied('fcntl_signal_number', lambda: fcntl.fcntl(left, fcntl.F_SETSIG, 10))
denied('fcntl_async_io', lambda: fcntl.fcntl(left, fcntl.F_SETFL, os.O_RDWR | os.O_ASYNC))
denied('tty_ioctl', lambda: fcntl.ioctl(left, termios.TIOCGWINSZ, bytes(8)))
denied('preopened_file_write', lambda: os.write(preopened, b'blocked'))
os.close(preopened)

# Supported transport operations must still function after the restrictions.
left.settimeout(.5)
right.setblocking(False)
left.sendmsg([b'private-rpc'])
packet, ancillary, flags, _ = right.recvmsg(64)
results['rpc_roundtrip'] = packet == b'private-rpc' and not ancillary
results['fcntl_get_flags'] = fcntl.fcntl(left, fcntl.F_GETFL) >= 0
fcntl.fcntl(left, fcntl.F_SETFD, fcntl.FD_CLOEXEC)
results['fcntl_close_on_exec'] = bool(fcntl.fcntl(left, fcntl.F_GETFD) & fcntl.FD_CLOEXEC)
flags = fcntl.fcntl(left, fcntl.F_GETFL)
fcntl.fcntl(left, fcntl.F_SETFL, flags | os.O_NONBLOCK)
results['own_limit_query'] = list(resource.prlimit(0, resource.RLIMIT_NOFILE))
results['address_space_limit'] = list(resource.prlimit(0, resource.RLIMIT_AS))
results['file_size_limit'] = list(resource.prlimit(0, resource.RLIMIT_FSIZE))
results['random_available'] = len(os.urandom(16)) == 16
left.close(); right.close()
print(json.dumps(results), flush=True)
'''


class SandboxIdentityTests(unittest.TestCase):
    def test_mixed_real_effective_or_saved_identity_is_rejected(self):
        defaults = {"getuid": 1000, "getgid": 1000, "getresuid": (1000, 1000, 1000),
                    "getresgid": (1000, 1000, 1000), "getgroups": [1000]}
        cases = ({"getuid": 0}, {"getgid": 0}, {"getresuid": (1000, 0, 1000)},
                 {"getresuid": (1000, 1000, 0)}, {"getresgid": (1000, 0, 1000)},
                 {"getresgid": (1000, 1000, 0)}, {"getgroups": [1000, 0]})
        from contextlib import ExitStack
        for case in cases:
            with self.subTest(case=case), ExitStack() as stack:
                for name, result in (defaults | case).items():
                    stack.enter_context(patch.object(sandbox.os, name, return_value=result))
                load = stack.enter_context(patch.object(sandbox.C, "CDLL"))
                with self.assertRaises(PermissionError):
                    sandbox.install()
                load.assert_not_called()

    def test_incomplete_or_present_capabilities_are_rejected(self):
        defaults = {"getuid": 1000, "getgid": 1000, "getresuid": (1000, 1000, 1000),
                    "getresgid": (1000, 1000, 1000), "getgroups": [1000]}
        from contextlib import ExitStack
        for contents in ("CapEff:\t0\n", "CapInh:\t0\nCapPrm:\t1\nCapEff:\t0\nCapAmb:\t0\n"):
            with self.subTest(contents=contents), ExitStack() as stack:
                for name, result in defaults.items():
                    stack.enter_context(patch.object(sandbox.os, name, return_value=result))
                stack.enter_context(patch.object(sandbox.Path, "read_text", return_value=contents))
                load = stack.enter_context(patch.object(sandbox.C, "CDLL"))
                with self.assertRaises(PermissionError):
                    sandbox.install()
                load.assert_not_called()


@unittest.skipIf(os.getuid() == 0, "real sandbox fixture requires an existing unprivileged test user")
class SandboxProcessTests(unittest.TestCase):
    def test_dangerous_syscalls_denied_and_private_transport_keeps_working(self):
        victim_code = ('import json,resource,sys; '
                       'print(json.dumps(resource.getrlimit(resource.RLIMIT_NOFILE)),flush=True); '
                       'sys.stdin.readline(); '
                       'print(json.dumps(resource.getrlimit(resource.RLIMIT_NOFILE)),flush=True)')
        victim = subprocess.Popen([sys.executable, "-I", "-B", "-c", victim_code],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        try:
            before = json.loads(victim.stdout.readline())
            with tempfile.TemporaryDirectory(prefix="hotstone-sandbox-probe-") as temp:
                fixture = Path(temp) / "fixture.txt"
                fixture.write_text("Only this private test file is used.\n")
                result = subprocess.run([sys.executable, "-I", "-B", "-c", PROBE,
                                         str(SOURCE), str(fixture), str(victim.pid)],
                                        capture_output=True, text=True, timeout=15)
                self.assertEqual(result.returncode, 0, result.stderr)
                observed = json.loads(result.stdout)
                names = ('open', 'unlink', 'chmod', 'new_socket', 'fork', 'exec', 'signal',
                         'identity_change', 'dumpability_change', 'other_process_limit', 'own_limit_change',
                         'fcntl_signal_owner', 'fcntl_signal_number', 'fcntl_async_io', 'tty_ioctl')
                for name in names:
                    with self.subTest(operation=name):
                        self.assertEqual(observed[name], {"denied": True, "errno": errno.EPERM})
                self.assertTrue(observed['rpc_roundtrip'])
                self.assertTrue(observed['fcntl_get_flags'])
                self.assertTrue(observed['fcntl_close_on_exec'])
                self.assertTrue(observed['random_available'])
                self.assertEqual(observed['own_limit_query'], [64, 64])
                self.assertEqual(observed['address_space_limit'], [512 * 1024 * 1024] * 2)
                self.assertEqual(observed['file_size_limit'], [0, 0])
                self.assertEqual(observed['preopened_file_write'],
                                 {'denied': True, 'errno': errno.EFBIG})
                self.assertTrue(fixture.exists())
                self.assertEqual(fixture.read_text(), "Only this private test file is used.\n")
            victim.stdin.write("finish\n")
            victim.stdin.flush()
            after = json.loads(victim.stdout.readline())
            self.assertEqual(before, after)
            victim.wait(timeout=3)
        finally:
            if victim.poll() is None:
                victim.kill()
                victim.wait(timeout=3)
            victim.stdin.close()
            victim.stdout.close()


if __name__ == "__main__":
    unittest.main()
