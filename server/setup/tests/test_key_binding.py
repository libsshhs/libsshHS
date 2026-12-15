"""Key/account transition regression; root ownership boundary is explicit mock."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src/hotstone-login'))
import server_keys
from login_keys import public_line
from setup_system import write


class AtomicLoginBindingTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / 'authorized_key.json'
        self.key = Ed25519PrivateKey.generate().public_key()
        self.public = public_line(self.key).decode().strip()
        self.bound = {'schema': 1, 'user': 'alice', 'public_key': self.public}
        boundary = patch.object(server_keys, 'trusted_file', side_effect=lambda path, **kw: path.read_bytes())
        self.read = boundary.start()
        self.addCleanup(boundary.stop)
        self.publish(self.bound)

    def publish(self, value):
        write(self.path, json.dumps(value).encode(), 0o600)

    def test_current_user_accepts_only_bound_key(self):
        key = server_keys.load_login_for_user('alice', self.path)
        self.assertEqual(public_line(key), public_line(self.key))
        self.read.assert_called_with(self.path, private=True)

    def test_new_account_key_never_authorizes_old_account_during_reload(self):
        new_key = Ed25519PrivateKey.generate().public_key()
        self.publish({'schema': 1, 'user': 'bob', 'public_key': public_line(new_key).decode().strip()})
        with self.assertRaises(PermissionError):
            server_keys.load_login_for_user('alice', self.path)
        self.assertEqual(public_line(server_keys.load_login_for_user('bob', self.path)), public_line(new_key))

    def test_rollback_restores_previous_account_binding(self):
        self.publish({**self.bound, 'user': 'bob'})
        self.publish(self.bound)
        self.assertEqual(public_line(server_keys.load_login_for_user('alice', self.path)), public_line(self.key))
        with self.assertRaises(PermissionError):
            server_keys.load_login_for_user('bob', self.path)

    def test_schema_metadata_and_key_changes_fail_closed(self):
        for value in ([], {**self.bound, 'schema': True}, {**self.bound, 'schema': 2},
                      {**self.bound, 'extra': 1}, {**self.bound, 'public_key': None},
                      {**self.bound, 'public_key': 'ssh-ed25519 invalid'}):
            with self.subTest(value=value):
                self.publish(value)
                with self.assertRaises((ValueError, PermissionError)):
                    server_keys.load_login_for_user('alice', self.path)
