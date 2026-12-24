"""Run with the unpacked Windows test client's Python. No USB key is used."""
import base64
import contextlib
import hashlib
import io
from pathlib import Path
import socket
import subprocess as sp
import sys
import tempfile
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
PC = Path(sys.executable).resolve().parents[1]
sys.path.insert(0, str(PC))
import hotstone_fido2 as app
import security_key as sk
from libsshhs import SSHError

WSL = [r"C:\Windows\System32\wsl.exe", "-d", "Ubuntu-24.04"]
PEER = ["/usr/bin/python3", "-I", "-B", "tests/fido2_client_peer.py"]
RESTRICTED = WSL + ["-u", "root", "--", "/usr/bin/setpriv", "--reuid=nobody", "--regid=nogroup",
                    "--clear-groups", "--inh-caps=-all", "--ambient-caps=-all", "--no-new-privs"] + PEER


def pin(data):
    return "SHA256:" + base64.b64encode(hashlib.sha256(data).digest()).decode().rstrip("=")


def dummy(packet):
    provider = sk.field(str(PROVIDER).encode("ascii"))
    header = sk.Reader(sk.Reader(packet).string())
    prefix = header.take(10)
    assert prefix == bytes.fromhex("05000000010100000000")
    key = header.string()
    assert header.string() == b"internal"
    request = sk.field(prefix + sk.field(key) + provider + header.rest)
    res = sp.run(WSL + ["--", "/usr/lib/openssh/ssh-sk-helper"], cwd=ROOT, input=request,
                 capture_output=True, timeout=16, check=True)
    return res.stdout


class NativeClient(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lib = app.Library("client", PC / "bin/sshhs_client.dll")
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.path = Path(cls.temp.name) / "fixture"
        result = sp.run(WSL + ["--"] + PEER + [PROVIDER], cwd=ROOT, capture_output=True, timeout=25)
        if result.returncode:
            raise RuntimeError(result.stderr[:512])
        cls.line, encrypted = result.stdout.split(b"\n", 1)
        cls.path.write_bytes(encrypted)
        cls.login_pin = pin(base64.b64decode(cls.line.split()[1]))
        with patch.object(sk, "read_passphrase", return_value=b"fixture-only"):
            cls.public, cls.key = sk.unlock(cls.path, cls.login_pin)

    def test_file(self):
        with patch.object(sk, "read_passphrase", return_value=b"wrong") as ask:
            with self.assertRaises(ValueError):
                sk.unlock(self.path, "wrong-pin")
            ask.assert_not_called()
            with self.assertRaises(ValueError):
                sk.unlock(self.path, self.login_pin)
        with self.assertRaises(ValueError):
            sk.checked_public(self.key, pin(self.key), sk.SK)
        with self.assertRaises(ValueError):
            sk.checked_public(b"fake", "wrong", b"ssh-ed25519")
        self.assertEqual(len(self.public), 32)

    def test_signing(self):
        with patch.object(sk, "exchange", side_effect=dummy):
            signature = sk.sign(self.key, b"local fixture")
        for flags in (0, 1, 4, 0x45, 0x85):
            altered = signature[:-5] + bytes([flags]) + signature[-4:]
            response = sk.field(bytes.fromhex("0500000001") + sk.field(altered))
            with patch.object(sk, "exchange", return_value=response), self.assertRaises(ValueError):
                sk.sign(self.key, b"local fixture")
        for response in (b"", sk.field(b"\x05" + bytes(8)), sk.field(b"\x04" + bytes(4))):
            with patch.object(sk, "exchange", return_value=response), self.assertRaises((ValueError, RuntimeError)):
                sk.sign(self.key, b"local fixture")

    def test_windows_helper(self):
        # The invalid key type fails in the parser before device access.
        path = sk.windows_helper()
        with self.assertRaises(RuntimeError):
            sk.sign(sk.field(b"not-a-real-algorithm"), b"version-test")
        self.assertEqual(path.name, "ssh-sk-helper.exe")

    def test_account(self):
        check = app.AccountCheck()
        with self.assertRaises(RuntimeError):
            check.verify("nobody")
        check.event(15, 0, b"other\n")
        check.event(17, 0, bytes(4))
        with self.assertRaises(RuntimeError):
            check.verify("nobody")

    def connect(self, case):
        command = RESTRICTED
        line = self.line
        if case == "plain":
            command = command + ["--plain"]
            plain = Ed25519PrivateKey.generate()
            raw = plain.public_key().public_bytes_raw()
            line = b"ssh-ed25519 " + base64.b64encode(sk.field(b"ssh-ed25519") + sk.field(raw))
        child = sp.Popen(command, cwd=ROOT, stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.PIPE)
        try:
            child.stdin.write(line + b"\n")
            child.stdin.close()
            line = child.stdout.readline()
            if not line:
                raise RuntimeError(child.stderr.read()[:512])
            port, user, public = line.split()
            value = base64.b64decode(public)
            host = sk.checked_public(value, pin(value), b"ssh-ed25519")
            if case == "host":
                host = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
            def provider(packet):
                if case == "refused":
                    # A v5 error reply contains no signature. Never retry with
                    # another identity or treat the connection as a login.
                    return sk.field(bytes.fromhex("05 00000000 00000001"))
                reply = dummy(packet)
                if case == "tamper":
                    return reply[:-1] + bytes([reply[-1] ^ 1])
                return reply
            with patch.object(sk, "exchange", side_effect=provider) as calls:
                def run():
                    return app.connect(self.lib, "127.0.0.1", int(port), user.decode(),
                                       host, self.public, self.key)
                if case == "plain":
                    check = app.AccountCheck()
                    with socket.create_connection(("127.0.0.1", int(port)), timeout=10) as sock:
                        self.lib.run(user.decode(), host, raw, sock.recv, sock.sendall, plain.sign, check.event,
                                     requests=[app.Request(service=2, argument=b"id -un")])
                    check.verify(user.decode())
                    self.assertEqual(child.wait(timeout=10), 0)
                elif case == "shell":
                    # PTY on the actual remote channel. Local test runner has no interactive console.
                    out = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
                    with contextlib.redirect_stdout(out), patch.object(out, "isatty", return_value=True), \
                         patch.object(sys.stdin, "isatty", return_value=True), \
                         patch.object(app, "raw_terminal", return_value=contextlib.nullcontext()), \
                         patch.object(app.Console, "read_keyboard", return_value=None):
                        check = app.connect(self.lib, "127.0.0.1", int(port), user.decode(),
                                            host, self.public, self.key, shell=True)
                    self.assertEqual(check.status, 0)
                    self.assertIn(user, out.buffer.getvalue().splitlines())
                    self.assertEqual(child.wait(timeout=10), 0)
                elif case == "ok":
                    check = run()
                    check.verify(user.decode())
                    self.assertEqual(child.wait(timeout=10), 0)
                elif case == "refused":
                    with self.assertRaisesRegex(RuntimeError, "Signing cancelled or refused"):
                        run()
                    self.assertNotEqual(child.wait(timeout=10), 0)
                else:
                    with self.assertRaises(SSHError) as err:
                        run()
                    if case == "host":
                        self.assertEqual(err.exception.code, -6)
                    self.assertNotEqual(child.wait(timeout=10), 0)
                self.assertEqual(calls.call_count, int(case not in ("host", "plain")))
        finally:
            if child.poll() is None:
                try:
                    child.wait(timeout=4)
                except sp.TimeoutExpired:
                    child.kill()
                    child.wait()
            child.stdout.close()
            errors = child.stderr.read()
            child.stderr.close()
            if sys.exc_info()[0] is not None:
                print(errors[-850:], file=sys.stderr)

    def test_login(self):
        self.connect("ok")

    def test_shell(self):
        self.connect("shell")

    def test_plain_ed25519(self):
        self.connect("plain")

    def test_wrong_host(self):
        self.connect("host")

    def test_invalid_signature(self):
        self.connect("tamper")

    def test_signing_refused(self):
        self.connect("refused")


if __name__ == "__main__":
    PROVIDER = sys.argv.pop(1)
    unittest.main(verbosity=2)
