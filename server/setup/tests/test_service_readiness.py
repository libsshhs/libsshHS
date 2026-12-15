"""Real status/config files with explicit systemd and ownership fixtures."""
from contextlib import ExitStack
from copy import deepcopy
import hashlib
import json
import errno
import socket
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src/hotstone-login'))
import setup_service as service
import setup_wizard as wizard


class ServiceReadinessTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.status = self.root / 'status.json'
        self.active = self.root / 'active.toml'
        self.boot = self.root / 'boot'
        self.boot.write_text('fixture-boot\n')
        self.active.write_bytes(b'current reviewed configuration\n')
        self.digest = hashlib.sha256(self.active.read_bytes()).hexdigest()
        self.value = dict(schema=1, pid=111, start_ticks=923, reload_seq=4, boot='fixture-boot',
            address='127.0.0.1', port=2223, config_sha256=self.digest,
            attempted_config_sha256=self.digest, reload_error=None)
        self.settings = SimpleNamespace(address='127.0.0.1', port=2223)
        self.store()
        for key, value in [('STATUS', self.status), ('ACTIVE', self.active), ('BOOT', self.boot)]:
            self.stack.enter_context(patch.object(service, key, value))
        self.stack.enter_context(patch.object(service, 'trusted_file', side_effect=lambda path, **kw: path.read_bytes()))
        self.original_process = service._process
        self.process = self.stack.enter_context(patch.object(service, '_process', return_value=923))
        self.control = self.stack.enter_context(patch.object(service, 'ctl',
            side_effect=lambda action, *a, **kw: '111' if action == 'show' else 'active'))

    def store(self):
        self.status.write_text(json.dumps(self.value))

    def test_current_config_and_live_process_are_accepted(self):
        self.assertEqual(service.read_status(self.settings), self.value)

    def test_stale_boot_wrong_pid_and_reused_pid_are_rejected(self):
        original = deepcopy(self.value)
        for key, changed in [('boot', 'previous-boot'), ('pid', 112), ('start_ticks', 924)]:
            with self.subTest(field=key):
                self.value = {**original, key: changed}
                self.store()
                with self.assertRaises(PermissionError):
                    service.read_status()

    def test_modified_active_file_cannot_reuse_old_acknowledgment(self):
        self.active.write_bytes(b'new but not accepted\n')
        with self.assertRaisesRegex(RuntimeError, 'not accepted'):
            service.read_status()
        self.assertIsNone(service.managed_status())

    def test_failed_reload_is_never_reported_as_ready(self):
        self.value['reload_error'] = 'address already in use'
        self.store()
        with self.assertRaisesRegex(RuntimeError, 'last.*reload failed'):
            service.read_status()

    def test_reload_waits_for_new_sequence_on_same_process(self):
        before = deepcopy(self.value)
        after = {**before, 'reload_seq': before['reload_seq'] + 1}
        with patch.object(service, '_status', side_effect=[before, after]), \
             patch.object(service, 'read_status', return_value=after) as read, \
             patch.object(service.time, 'sleep'):
            self.assertEqual(service._wait(self.settings, self.digest, previous=before), after)
            read.assert_called_once_with(self.settings)

    def test_reload_rejects_restarted_supervisor(self):
        before = deepcopy(self.value)
        after = {**before, 'pid': 112, 'reload_seq': 5}
        with patch.object(service, '_status', return_value=after), self.assertRaisesRegex(PermissionError, 'restarted'):
            service._wait(self.settings, self.digest, previous=before)

    def test_rejected_candidate_is_reported_without_waiting_for_timeout(self):
        after = {**self.value, 'reload_seq': 5, 'reload_error': 'port busy'}
        with patch.object(service, '_status', return_value=after), self.assertRaisesRegex(RuntimeError, 'port busy'):
            service._wait(self.settings, self.digest, previous=self.value)

    def test_hup_targets_only_main_process(self):
        with patch.object(service, '_wait', return_value=self.value) as wait:
            service.reload(self.settings)
            self.assertIn((('kill', '--kill-whom=main', '--signal=SIGHUP', service.SERVICE), {}),
                          [(call.args, call.kwargs) for call in self.control.call_args_list])
            self.assertEqual(wait.call_args.kwargs['previous']['pid'], 111)

    def test_process_identity_requires_all_root_uids_and_live_start_time(self):
        proc = self.root / 'proc'
        directory = proc / '111'
        directory.mkdir(parents=True)
        (directory / 'stat').write_text('111 (name with spaces) S ' + ' '.join(['0'] * 18 + ['923']))
        status = directory / 'status'
        status.write_text('Uid:\t0\t0\t0\t0\n')
        with patch.object(service, 'PROC', proc):
            self.assertEqual(self.original_process(111), 923)
            status.write_text('Uid:\t0\t1000\t0\t0\n')
            with self.assertRaisesRegex(PermissionError, 'not root'):
                self.original_process(111)


class PortAvailabilityTests(unittest.TestCase):
    def test_same_endpoint_is_available_only_with_verified_managed_status(self):
        with socket.socket() as listener, \
             patch.object(wizard, 'unit_state', return_value={'active': False}), \
             patch.object(wizard, 'ACTIVE', Path('/nonexistent/hotstone-fixture.toml')):
            listener.bind(('127.0.0.1', 0))
            listener.listen(1)
            port = listener.getsockname()[1]
            with patch.object(service, 'managed_status', return_value={'address': '127.0.0.1', 'port': port}):
                wizard.available('127.0.0.1', port)
            for value in (None, {'address': '127.0.0.2', 'port': port},
                          {'address': '127.0.0.1', 'port': 1 if port != 1 else 2}):
                with self.subTest(status=value), patch.object(service, 'managed_status', return_value=value):
                    with self.assertRaises(OSError) as raised:
                        wizard.available('127.0.0.1', port)
                    self.assertEqual(raised.exception.errno, errno.EADDRINUSE)

    def test_legacy_socket_is_still_supported(self):
        with patch.object(service, 'managed_status', return_value=None), \
             patch.object(wizard, 'unit_state', return_value={'active': True}), \
             patch.object(wizard, 'bound', return_value=True):
            wizard.available('127.0.0.1', 2223)
