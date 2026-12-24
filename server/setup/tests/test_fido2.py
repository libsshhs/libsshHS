"""Independent broker, configuration, enrollment and counter checks for FIDO2."""
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src/hotstone-login'))
from auth_guard import AuthGuard, key_blob, record_counter, ssh_string as field
from login_keys import (SK_ALGORITHM, SK_APPLICATION, SecurityKey, check_login_mode, fingerprint,
                        login_bytes, login_public, public_line)
from setup_config import Settings
from setup_account import login_selection
import server_keys


def sha(value):
    return hashlib.sha256(value).digest()


class FidoTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.directory = Path(folder.name)
        self.host = Ed25519PrivateKey.generate()
        self.login = Ed25519PrivateKey.generate()
        self.key = SecurityKey(login_bytes(self.login.public_key()))
        self.account = []

    def guard(self):
        guard = AuthGuard("alice", self.key.raw, self.host, lambda: self.account.append('alice'),
                          security_key=self.key, counter_directory=self.directory)
        transcript = [b'SSH-2.0-OpenSSH', b'SSH-2.0-HotStone', b'\x14' + bytes(16),
                      b'\x14' + guard.challenge(), guard.host_blob, b'a', b'b', b'k']
        guard.sign_exchange(b'\x01' + b''.join(map(field, transcript)))
        return guard

    def proof(self, guard, *, flags=5, count=10, user=b'alice', blob=None, app=SK_APPLICATION,
              alg=SK_ALGORITHM, sig_alg=SK_ALGORITHM, signer=None, extra=b''):
        req = (b'\x32' + field(user) + field(b'ssh-connection') + field(b'publickey') +
               b'\x01' + field(alg) + field(blob or self.key.blob))
        metadata = bytes([flags]) + count.to_bytes(4, 'big')
        signature = (signer or self.login).sign(sha(app) + metadata + sha(field(guard.session_id) + req))
        return field(guard.session_id) + field(req) + field(field(sig_alg) + field(signature) + metadata + extra)

    def test_signed_approval_before_account_and_session(self):
        guard = self.guard()
        self.assertEqual(guard.counter_hint(bytes.fromhex('0000000a')), b'\x01')
        self.assertEqual(list(self.directory.iterdir()), [])
        with self.assertRaises(PermissionError):
            guard.require_session()
        self.assertEqual(guard.authenticate(self.proof(guard)), b'\x01')
        guard.require_session()
        self.assertEqual(self.account, ['alice'])
        with self.assertRaises(PermissionError):
            guard.authenticate(self.proof(guard))
        with self.assertRaises(PermissionError):
            guard.counter_hint(bytes(4))

    def test_missing_flags_untrusted_parser_and_wrong_signatures(self):
        for changes in ([dict(flags=flags) for flags in (0, 1, 4, 0x45, 0x85)] +
                        [dict(user=b'bob'), dict(alg=b'ssh-ed25519'), dict(sig_alg=b'ssh-ed25519'),
                         dict(app=b'ssh:elsewhere'), dict(blob=key_blob(self.key.raw)),
                         dict(signer=self.host), dict(extra=b'x'), dict(count=11)]):
            with self.subTest(**changes):
                guard = self.guard()
                guard.counter_hint(bytes.fromhex('0000000a'))
                with self.assertRaises((InvalidSignature, PermissionError, ValueError)):
                    guard.authenticate(self.proof(guard, **changes))
                self.assertFalse(guard.authenticated)
        self.assertEqual(self.account, [])
        self.assertEqual(list(self.directory.iterdir()), [])

    def test_counter_event_is_not_authority(self):
        guard = self.guard()
        with self.assertRaises(PermissionError):
            guard.authenticate(self.proof(guard))
        with self.assertRaises(PermissionError):
            guard.counter_hint(bytes(3))
        guard.counter_hint(bytes(4))
        with self.assertRaises(PermissionError):
            guard.counter_hint(bytes(4))
        plain = AuthGuard('alice', self.key.raw, self.host, lambda: None)
        with self.assertRaises(PermissionError):
            plain.counter_hint(bytes(4))

    def test_counter_serializes_concurrent_brokers_and_rejects_replay(self):
        def attempt(_):
            try:
                record_counter(self.directory, self.key, 77)
                return True
            except PermissionError:
                return False
        for n in [0, 0, 1]:
            record_counter(self.directory, self.key, n)
        with ThreadPoolExecutor(6) as pool:
            self.assertEqual(sum(pool.map(attempt, range(16))), 1)
        for n in (0, 1, 76, 77):
            with self.assertRaises(PermissionError):
                record_counter(self.directory, self.key, n)
        record_counter(self.directory, self.key, 78)
        record_counter(self.directory, SecurityKey(bytes(32)), 1)

    def test_untrusted_or_truncated_counter_file(self):
        record_counter(self.directory, self.key, 1)
        path, = self.directory.iterdir()
        path.write_bytes(b'')
        with self.assertRaises(PermissionError):
            record_counter(self.directory, self.key, 2)
        path.unlink()
        path.symlink_to(self.directory / 'absent')
        with self.assertRaises(OSError):
            record_counter(self.directory, self.key, 2)

    def test_cross_session_replay_does_not_consume_counter(self):
        other, guard = self.guard(), self.guard()
        guard.counter_hint(bytes.fromhex('0000000a'))
        with self.assertRaises(PermissionError):
            guard.authenticate(self.proof(other))
        self.assertFalse(guard.authenticated)
        self.assertEqual(list(self.directory.iterdir()), [])

    def test_wire_format_and_saved_identity(self):
        line = public_line(self.key).strip()
        self.assertEqual(login_public(line + b' PC'), self.key)
        from setup_guidance import canonical_host_key
        with self.assertRaises(ValueError):
            canonical_host_key(line.decode())
        self.assertEqual(fingerprint(self.key), 'SHA256:' + base64.b64encode(sha(self.key.blob)).decode().rstrip('='))
        file = self.directory / 'key.pub'
        file.write_bytes(line)
        self.assertEqual(login_selection('', file), (self.key, fingerprint(self.key)))
        self.assertEqual(login_selection(line.decode(), file), (self.key, fingerprint(self.key)))
        for blob in (self.key.blob + b'x', self.key.blob[:-1], self.key.blob[:-1] + b'x',
                     key_blob(self.key.raw), field(SK_ALGORITHM) + field(self.key.raw) + field(b'ssh:')):
            with self.assertRaises(ValueError):
                login_public(SK_ALGORITHM + b' ' + base64.b64encode(blob))
        for bad in (line + b'\n' + line, b'no-touch-required ' + line, line + b'\0',
                    b'ssh-ed25519 ' + line.split()[1]):
            with self.assertRaises(ValueError):
                login_public(bad)

    def test_snapshot_binds_account_and_key_type(self):
        binding = json.dumps({'schema': 1, 'user': 'alice',
                              'public_key': public_line(self.key).decode().strip()}).encode()
        with patch.object(server_keys, 'trusted_file', return_value=binding):
            self.assertEqual(server_keys.load_login_for_user('alice'), self.key)
            with self.assertRaises(PermissionError):
                server_keys.load_login_for_user('bob')
        for key, mode in [(self.key, False), (self.login.public_key(), True), (self.key, 1)]:
            with self.assertRaises(ValueError):
                check_login_mode(key, mode)

    def test_configuration_round_trip_and_old_default(self):
        settings = Settings('alice', '127.0.0.1', 2223, self.directory / 'key', require_fido2=True)
        data = settings.dump()
        with patch('setup_config.pwd.getpwnam') as getuser:
            getuser.return_value.pw_shell = '/bin/sh'
            getuser.return_value.pw_uid = 1234
            self.assertEqual(Settings.from_bytes(data), settings)
            self.assertFalse(Settings.from_bytes(data.replace(b'require_fido2 = true\n', b'')).require_fido2)
            with self.assertRaises(ValueError):
                Settings.from_bytes(data.replace(b'require_fido2 = true', b'require_fido2 = 1'))
