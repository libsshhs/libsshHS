"""Production probe orchestration, with privileged boundaries explicitly mocked.

Real key material, temporary files, loopback accept and error cleanup run here.
The target's PAM/systemd/UID transitions require the separate Debian acceptance.
"""
from contextlib import contextmanager, ExitStack
import json
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src/hotstone-login'))
import setup_production_probe as probe
import pam_session
from login_keys import public_line


class ProductionProbeTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.stage = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        (self.stage / 'user').mkdir()
        self.host = Ed25519PrivateKey.generate()
        self.login = Ed25519PrivateKey.generate().public_key()
        (self.stage / 'root-host-key').write_bytes(self.host.private_bytes(
            ser.Encoding.PEM, ser.PrivateFormat.OpenSSH, ser.NoEncryption()))
        (self.stage / 'probe-settings.toml').write_text('fixture only')
        self.account = SimpleNamespace(pw_name='alice', pw_uid=1001, pw_gid=1001)
        self.settings = SimpleNamespace(validate=lambda: self.account, sftp=True)
        self.events = []
        for name in ('prerequisites', 'prepare_runtime'):
            self.stack.enter_context(patch.object(probe, name))
        self.stack.enter_context(patch.object(probe, 'load_host', return_value=self.host))
        self.trusted = self.stack.enter_context(patch.object(probe, 'trusted_file',
            side_effect=lambda path, **kw: path.read_bytes()))
        self.policy = self.stack.enter_context(patch.object(pam_session, 'validate_pam_policy',
            side_effect=lambda: self.events.append('policy')))
        self.snapshot = self.stack.enter_context(patch.object(pam_session, 'snapshot_login_history',
            side_effect=lambda: self.events.append('snapshot') or 'before'))
        self.history = self.stack.enter_context(patch.object(pam_session, 'verify_login_history',
            side_effect=lambda *a, **kw: self.events.append('history') or {'login_and_logout_recorded': True}))
        self.listener = self.stack.enter_context(patch.object(probe, 'listener', side_effect=self.listen))
        self.client = Mock(side_effect=self.as_user)

    @contextmanager
    def listen(self, directory, settings_file, library):
        self.events.append('listener')
        self.assertEqual(settings_file, self.stage / 'probe-settings.toml')
        self.assertEqual((directory / 'host_ed25519').stat().st_mode & 0o777, 0o600)
        binding = json.loads((directory / 'authorized_key.json').read_text())
        self.assertEqual(binding['user'], 'alice')
        self.assertEqual(binding['public_key'], public_line(self.login).decode().strip())
        yield 32123
        self.events.append('closed')

    def as_user(self, account, script, args, **kwargs):
        self.assertIs(account, self.account)
        self.assertEqual(script, 'setup_probe.py')
        self.events.append(args[0])
        self.assertNotIn('--self-test', args)
        if args[0] == '--prepare':
            return subprocess.CompletedProcess(args, 0, public_line(self.login), b'')
        self.assertEqual(args[0], '--production-client')
        self.assertEqual(args[-1], '32123')
        self.assertEqual(kwargs['data'], public_line(self.host.public_key()))
        return subprocess.CompletedProcess(args, 0)

    def run_probe(self):
        return probe.check(self.stage, self.settings, Path('/fixture/libsshhs.so'), self.client)

    def assert_no_test_secrets(self):
        self.assertFalse((self.stage / 'production-probe/host_ed25519').exists())
        self.assertFalse((self.stage / 'production-probe/authorized_key.json').exists())

    def test_production_client_and_completed_history_are_required(self):
        result = self.run_probe()
        self.assertEqual(self.events, ['policy', 'snapshot', '--prepare', 'listener', '--production-client', 'closed', 'history'])
        self.assertEqual(result['path'], 'production')
        self.assertTrue(result['login_history']['login_and_logout_recorded'])
        self.assert_no_test_secrets()

    def test_missing_completed_history_fails_and_removes_test_secrets(self):
        self.history.side_effect = RuntimeError('missing wtmpdb logout')
        with self.assertRaisesRegex(RuntimeError, 'missing wtmpdb logout'):
            self.run_probe()
        self.assert_no_test_secrets()

    def test_corrupt_database_has_actionable_context(self):
        self.history.side_effect = sqlite3.DatabaseError('corrupt fixture')
        with self.assertRaisesRegex(RuntimeError, 'Production login test failed.*corrupt fixture'):
            self.run_probe()
        self.assert_no_test_secrets()

    def test_invalid_candidate_after_key_copy_still_cleans_secrets(self):
        self.trusted.side_effect = lambda path, **kw: (_ for _ in ()).throw(
            PermissionError('candidate rejected')) if path.name == 'probe-settings.toml' else path.read_bytes()
        with self.assertRaisesRegex(RuntimeError, 'candidate rejected'):
            self.run_probe()
        self.listener.assert_not_called()
        self.assert_no_test_secrets()

    def test_real_client_failure_never_reports_success(self):
        def client(account, script, args, **kwargs):
            if args[0] == '--production-client':
                raise subprocess.CalledProcessError(126, args)
            return self.as_user(account, script, args, **kwargs)
        self.client.side_effect = client
        with self.assertRaisesRegex(RuntimeError, 'Production login test failed'):
            self.run_probe()
        self.history.assert_not_called()
        self.assert_no_test_secrets()

    def test_pam_policy_failure_precedes_key_generation_and_listener(self):
        self.policy.side_effect = PermissionError('duplicate accounting module')
        with self.assertRaisesRegex(PermissionError, 'duplicate accounting'):
            self.run_probe()
        self.client.assert_not_called()
        self.listener.assert_not_called()


class LoopbackProbeListenerTests(unittest.TestCase):
    def test_loopback_listener_spawns_real_broker_mode_without_test_identity_flag(self):
        with tempfile.TemporaryDirectory() as name:
            directory = Path(name)
            child = Mock(pid=99999)
            child.poll.return_value = 0
            captured = []
            def popen(command, **kwargs):
                captured.append((command, kwargs))
                return child
            with patch.object(probe.subprocess, 'Popen', side_effect=popen):
                with probe.listener(directory, directory / 'candidate', Path('/fixture/libsshhs.so')) as port:
                    with socket.create_connection(('127.0.0.1', port), timeout=1):
                        deadline = time.monotonic() + 2
                        while not captured and time.monotonic() < deadline:
                            time.sleep(.01)
                    self.assertTrue(captured)
            command, kwargs = captured[0]
            self.assertEqual(command[:6], ['/usr/bin/systemd-run', '--scope', '--quiet', '--collect',
                                          '--slice=system.slice', '--'])
            self.assertIn('--connection', command)
            self.assertIn('--probe-key-directory', command)
            self.assertNotIn('--self-test', command)
            self.assertNotIn('--test-identity', command)
            self.assertTrue(kwargs['start_new_session'])
            self.assertEqual(len(kwargs['env']['INVOCATION_ID']), 32)
            child.wait.assert_called()

    def test_cleanup_escalates_only_the_owned_broker_group(self):
        child = Mock(pid=22222)
        child.poll.return_value = None
        child.wait.side_effect = [subprocess.TimeoutExpired('fixture', 3), 0]
        with patch.object(probe.os, 'killpg') as kill:
            probe.stop_child(child)
        self.assertEqual([call.args for call in kill.call_args_list],
            [(22222, probe.signal.SIGTERM), (22222, probe.signal.SIGKILL)])

    def test_runtime_requires_root_before_any_filesystem_operation(self):
        with patch.object(probe.os, 'geteuid', return_value=1000), self.assertRaises(PermissionError):
            probe.prepare_runtime()
