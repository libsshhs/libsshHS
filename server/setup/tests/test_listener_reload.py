"""Listener continuity, bounded admission and immutable broker handoff.

TCP binds and memfd seals are real; broker spawns/system privileges are isolated.
The separate managed-listener smoke test exercises real SSH over this loop.
"""
from dataclasses import replace
import errno
import hashlib
import json
import os
from pathlib import Path
import pwd
import signal
import socket
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

SOURCE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SOURCE / 'src/hotstone-login'))
import listener_runtime as runtime
import login_server
import session_runner
from preauth import IDENTIFICATION
from setup_config import Settings, connection_limits, effective_settings


def unused_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


class ListenerReloadTests(unittest.TestCase):
    def setUp(self):
        user = pwd.getpwuid(os.getuid())
        self.settings = Settings(user.pw_name, '127.0.0.1', unused_port(),
                                 Path(user.pw_dir) / 'fixture-key.pub', banner='')
        self.args = SimpleNamespace(settings=Path('/not-read/active.toml'), library=Path('/not-loaded/library.so'))
        writer = patch.object(runtime, 'write_status')
        self.writer = writer.start()
        self.addCleanup(writer.stop)
        logger = patch.object(runtime, 'log')
        logger.start()
        self.addCleanup(logger.stop)
        identity_patch = patch.object(runtime, 'CodeIdentity')
        identity_patch.start().return_value.sha256 = 'f' * 64
        self.addCleanup(identity_patch.stop)
        self.supervisor = runtime.ListenerSupervisor(self.args, self.settings.dump())
        self.addCleanup(self.supervisor.close)

    def finish_preflight(self):
        for ident in list(self.supervisor.preflights):
            self.supervisor._preflight_event(ident, runtime.selectors.EVENT_READ | runtime.selectors.EVENT_WRITE)
        self.supervisor._promote_ready()

    def client_prefix(self, client):
        # A complete bounded initial KEXINIT; native contents are exercised by
        # the separate real-SSH fixture, these broker spawns are deliberate mocks.
        client.sendall(b'SSH-2.0-Fixture\r\n' + b'\0\0\0\x0c\x0a\x14' + b'\0' * 10)

    def connect_and_spawn(self, process):
        client = socket.create_connection(('127.0.0.1', self.supervisor.settings.port), timeout=1,
                                          source_address=(f'127.0.0.{process.pid % 240 + 2}', 0))
        self.addCleanup(client.close)
        self.client_prefix(client)
        with patch.object(runtime.subprocess, 'Popen', return_value=process):
            self.supervisor.accept()
            self.finish_preflight()
        return client

    def child(self, pid):
        process = Mock(pid=pid)
        process.poll.return_value = None
        return process

    def reload(self, candidate):
        with patch.object(runtime, 'trusted_file', return_value=candidate.dump()):
            return self.supervisor.reload()

    def test_reload_preserves_two_brokers_counts_pending_and_source_penalties(self):
        first, second = self.child(500001), self.child(500002)
        self.connect_and_spawn(first)
        self.connect_and_spawn(second)
        self.supervisor.gate.authenticated(first.pid)
        self.supervisor.gate.failures['198.51.100.1'] = (1, 4, 99)
        before = dict(self.supervisor.gate.connections)
        old_fd = self.supervisor.listener.fileno()
        candidate = replace(self.settings, port=unused_port(), max_connections=2,
                            max_startups=1, max_startups_per_source=1)
        self.assertTrue(self.reload(candidate))
        self.assertEqual(self.supervisor.gate.connections, before)
        self.assertEqual(self.supervisor.gate.pending, {second.pid: before[second.pid]})
        self.assertEqual(self.supervisor.gate.failures['198.51.100.1'], (1, 4, 99))
        self.assertEqual(self.supervisor.gate.allow('new')[1], 'connection_limit')
        first.terminate.assert_not_called()
        second.terminate.assert_not_called()
        self.assertNotEqual(self.supervisor.listener.fileno(), old_fd)
        with socket.create_connection(('127.0.0.1', candidate.port), timeout=1):
            pass
        with self.assertRaises(OSError):
            socket.create_connection(('127.0.0.1', self.settings.port), timeout=.2)

    def test_same_endpoint_reload_reuses_listener(self):
        listener = self.supervisor.listener
        candidate = replace(self.settings, sftp=False)
        self.assertTrue(self.reload(candidate))
        self.assertIs(self.supervisor.listener, listener)
        self.assertFalse(self.supervisor.settings.sftp)

    def test_dual_stack_listener_accepts_ipv4_mapped_and_ipv6_loopback(self):
        candidate = replace(self.settings, address='::', port=unused_port())
        try:
            listener = runtime.open_listener(candidate)
        except OSError as error:
            if error.errno in (errno.EAFNOSUPPORT, errno.EPROTONOSUPPORT, errno.EADDRNOTAVAIL):
                self.skipTest('IPv6 is unavailable in this environment')
            raise
        with listener:
            self.assertEqual(listener.getsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY), 0)
            with socket.create_connection(('127.0.0.1', candidate.port), timeout=1):
                accepted, peer = listener.accept()
                accepted.close()
                self.assertEqual(runtime.source_key(peer[0]), runtime.source_key('127.0.0.1'))
            with socket.create_connection(('::1', candidate.port), timeout=1):
                accepted, peer = listener.accept()
                accepted.close()
                self.assertEqual(peer[0], '::1')

    def test_busy_replacement_port_preserves_listener_config_and_existing_broker(self):
        process = self.child(500003)
        self.connect_and_spawn(process)
        before = self.supervisor.listener
        with socket.socket() as occupied:
            occupied.bind(('127.0.0.1', 0))
            occupied.listen()
            candidate = replace(self.settings, port=occupied.getsockname()[1])
            self.assertFalse(self.reload(candidate))
        self.assertIs(self.supervisor.listener, before)
        self.assertEqual(self.supervisor.config_bytes, self.settings.dump())
        self.assertEqual(self.supervisor.settings.port, self.settings.port)
        process.terminate.assert_not_called()
        status = self.writer.call_args.args[1]
        self.assertEqual(status['config_sha256'], hashlib.sha256(self.settings.dump()).hexdigest())
        self.assertEqual(status['attempted_config_sha256'], hashlib.sha256(candidate.dump()).hexdigest())
        self.assertIn('OSError', status['reload_error'])
        self.assertEqual(status['reload_seq'], 1)

    def test_parse_failure_preserves_working_listener(self):
        before = self.supervisor.listener
        with patch.object(runtime, 'trusted_file', return_value=b'[broken'):
            self.assertFalse(self.supervisor.reload())
        self.assertIs(self.supervisor.listener, before)
        self.assertEqual(self.writer.call_args.args[1]['attempted_config_sha256'], hashlib.sha256(b'[broken').hexdigest())

    def test_reload_acknowledgment_binds_hash_endpoint_and_process_identity(self):
        candidate = replace(self.settings, sftp=False)
        self.assertTrue(self.reload(candidate))
        value = self.writer.call_args.args[1]
        self.assertEqual(value['schema'], 1)
        self.assertEqual(value['pid'], os.getpid())
        self.assertGreater(value['start_ticks'], 0)
        self.assertEqual(value['boot'], Path('/proc/sys/kernel/random/boot_id').read_text().strip())
        self.assertEqual(value['config_sha256'], hashlib.sha256(candidate.dump()).hexdigest())
        self.assertEqual((value['address'], value['port']), ('127.0.0.1', candidate.port))
        self.assertIsNone(value['reload_error'])
        self.assertEqual(value['effective_limits'], connection_limits(candidate))

    def test_failed_status_publication_keeps_original_listener(self):
        before = self.supervisor.listener
        candidate = replace(self.settings, port=unused_port())
        self.writer.side_effect = OSError(errno.ENOSPC, 'fixture full filesystem')
        self.assertFalse(self.reload(candidate))
        self.assertIs(self.supervisor.listener, before)
        self.assertEqual(self.supervisor.settings, self.settings)
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', candidate.port))

    def test_failed_registration_does_not_replace_old_listener(self):
        before = self.supervisor.listener
        candidate = replace(self.settings, port=unused_port())
        with patch.object(self.supervisor.selector, 'register', side_effect=OSError(errno.ENOMEM, 'fixture')):
            self.assertFalse(self.reload(candidate))
        self.assertIs(self.supervisor.listener, before)

    def test_spawn_failure_does_not_stop_existing_broker_or_listener(self):
        first = self.child(500004)
        self.connect_and_spawn(first)
        client = socket.create_connection(('127.0.0.1', self.settings.port), timeout=1)
        self.addCleanup(client.close)
        self.client_prefix(client)
        before_fds = set(os.listdir('/proc/self/fd'))
        with patch.object(runtime.subprocess, 'Popen', side_effect=OSError(errno.EAGAIN, 'fixture resource limit')):
            self.supervisor.accept()
            self.finish_preflight()
        self.assertEqual(set(os.listdir('/proc/self/fd')), before_fds)
        self.assertEqual(set(self.supervisor.children), {first.pid})
        first.terminate.assert_not_called()
        self.assertTrue(self.supervisor.running)

    def test_pipe_failure_is_local_and_does_not_consume_admission(self):
        client = socket.create_connection(('127.0.0.1', self.settings.port), timeout=1)
        self.addCleanup(client.close)
        self.client_prefix(client)
        with patch.object(runtime.os, 'pipe', side_effect=OSError(errno.EMFILE, 'fixture')):
            self.supervisor.accept()
            self.finish_preflight()
        self.assertEqual(self.supervisor.children, {})
        self.assertEqual(self.supervisor.gate.connections, {})
        self.assertTrue(self.supervisor.running)

    def test_post_spawn_registration_failure_only_terminates_new_child(self):
        first, second = self.child(500005), self.child(500006)
        self.connect_and_spawn(first)
        client = socket.create_connection(('127.0.0.1', self.settings.port), timeout=1)
        self.addCleanup(client.close)
        self.client_prefix(client)
        before_fds = set(os.listdir('/proc/self/fd'))
        self.supervisor.accept()
        with patch.object(runtime.subprocess, 'Popen', return_value=second), \
             patch.object(self.supervisor.selector, 'register', side_effect=OSError(errno.ENOMEM, 'fixture')):
            self.finish_preflight()
        self.assertEqual(set(os.listdir('/proc/self/fd')), before_fds)
        self.assertEqual(set(self.supervisor.children), {first.pid})
        first.terminate.assert_not_called()
        second.terminate.assert_called_once()
        self.assertEqual(set(self.supervisor.gate.connections), {first.pid})

    def test_new_broker_gets_sealed_current_settings_after_rejected_reload(self):
        with patch.object(runtime, 'trusted_file', return_value=b'[bad'):
            self.assertFalse(self.supervisor.reload())
        captured = {}
        def spawn(command, **kwargs):
            fd = int(command[command.index('--settings-fd') + 1])
            captured['data'] = runtime.read_snapshot(os.dup(fd), owner=os.getuid())
            return self.child(500007)
        client = socket.create_connection(('127.0.0.1', self.settings.port), timeout=1)
        self.addCleanup(client.close)
        self.client_prefix(client)
        with patch.object(runtime.subprocess, 'Popen', side_effect=spawn):
            self.supervisor.accept()
            self.finish_preflight()
        self.assertEqual(captured['data'], self.settings.dump())

    def test_changed_program_identity_refuses_only_new_spawn(self):
        first = self.child(500009)
        self.connect_and_spawn(first)
        self.supervisor.code_identity.verify.side_effect = RuntimeError('changed runtime generation')
        client = socket.create_connection(('127.0.0.1', self.settings.port), timeout=1)
        self.addCleanup(client.close)
        self.client_prefix(client)
        with patch.object(runtime.subprocess, 'Popen') as spawn:
            self.supervisor.accept()
            self.finish_preflight()
            spawn.assert_not_called()
        self.assertEqual(set(self.supervisor.children), {first.pid})
        first.terminate.assert_not_called()
        self.assertTrue(self.supervisor.running)

    def test_normal_service_stop_still_terminates_brokers(self):
        child = self.child(500008)
        self.connect_and_spawn(child)
        self.supervisor.close()
        child.terminate.assert_called_once()

    def test_hup_handler_is_installed_before_readiness_is_published(self):
        def acknowledge(*args, **kwargs):
            self.assertTrue(callable(signal.getsignal(signal.SIGHUP)))
            self.supervisor.running = False
        self.writer.side_effect = acknowledge
        self.supervisor.run()


class SnapshotAndBudgetTests(unittest.TestCase):
    def test_snapshot_is_kernel_sealed_against_write_and_truncate(self):
        fd = runtime.snapshot_fd(b'immutable configuration')
        try:
            for operation in (lambda: os.write(fd, b'evil'), lambda: os.ftruncate(fd, 0)):
                with self.assertRaises(OSError) as caught:
                    operation()
                self.assertEqual(caught.exception.errno, errno.EPERM)
            self.assertEqual(runtime.read_snapshot(os.dup(fd), owner=os.getuid()), b'immutable configuration')
        finally:
            os.close(fd)

    def test_unsealed_file_and_wrong_owner_are_rejected(self):
        with tempfile.TemporaryFile() as temporary:
            temporary.write(b'not a sealed memfd')
            temporary.flush()
            with self.assertRaises((OSError, PermissionError)):
                runtime.read_snapshot(os.dup(temporary.fileno()), owner=os.getuid())
        fd = runtime.snapshot_fd(b'configuration')
        try:
            with self.assertRaises(PermissionError):
                runtime.read_snapshot(os.dup(fd), owner=os.getuid() + 1)
        finally:
            os.close(fd)

    def test_defaults_and_legacy_requested_limits_are_bounded(self):
        user = pwd.getpwuid(os.getuid())
        current = Settings(user.pw_name, '127.0.0.1', 2223, Path('/fixture.pub'))
        self.assertEqual((current.max_connections, current.max_startups, current.max_channels), (16, 64, 8))
        legacy = replace(current, max_connections=256, max_startups=32, max_channels=16)
        loaded = Settings.from_bytes(legacy.dump())
        self.assertEqual(loaded, legacy)
        chosen = effective_settings(loaded)
        self.assertEqual((chosen.max_connections, chosen.max_startups, chosen.max_channels), (16, 32, 8))
        restrictive = replace(current, max_connections=2, max_startups=2, max_startups_per_source=1, max_channels=1, max_handshakes=2)
        self.assertEqual(effective_settings(Settings.from_bytes(restrictive.dump())), restrictive)

    def test_unknown_entries_report_validation_error_without_nameerror(self):
        user = pwd.getpwuid(os.getuid())
        settings = Settings(user.pw_name, '127.0.0.1', 2223, Path('/fixture.pub'))
        with self.assertRaisesRegex(ValueError, 'Unknown configuration entry|Unbekannter Konfigurationseintrag'):
            Settings.from_bytes(settings.dump() + b'unknown_field = 1\n')

    def test_status_is_atomic_private_and_does_not_follow_symlink(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            path = directory / 'listener-status.json'
            # Only directory trust is substituted for this ordinary-UID fixture.
            with patch.object(runtime, '_status_directory'):
                runtime.write_status(path, {'schema': 1, 'value': 'first'}, owner=os.getuid())
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                runtime.write_status(path, {'schema': 1, 'value': 'second'}, owner=os.getuid())
                self.assertEqual(json.loads(path.read_text())['value'], 'second')
                self.assertEqual(list(directory.iterdir()), [path])
                path.unlink()
                victim = directory / 'victim'
                victim.write_text('unchanged')
                path.symlink_to(victim)
                with self.assertRaises(PermissionError):
                    runtime.write_status(path, {'bad': True}, owner=os.getuid())
                self.assertEqual(victim.read_text(), 'unchanged')

    def test_session_oom_reset_writes_neutral_score_only_when_explicitly_invoked(self):
        with patch.object(Path, 'write_text') as write:
            session_runner.reset_oom_score()
        write.assert_called_once_with('0\n')
        with patch.object(Path, 'write_text') as write:
            login_server.broker_oom_score()
        write.assert_called_once_with('500\n')

    def test_session_oom_reset_failure_propagates_before_user_execution(self):
        with patch.object(Path, 'write_text', side_effect=PermissionError('fixture')):
            with self.assertRaises(PermissionError):
                session_runner.reset_oom_score()

    def test_probe_identities_reject_unprivileged_nonloopback_and_test_bypass(self):
        for uid, peer, test_identity in ((1000, '127.0.0.1', None), (0, '192.0.2.1', None),
                                         (0, '127.0.0.1', ('test',))):
            conn = SimpleNamespace(getpeername=lambda: (peer, 2223))
            with patch.object(login_server.os, 'getuid', return_value=uid), \
                 self.assertRaisesRegex(PermissionError, 'root and loopback'):
                login_server.serve_connection(conn, None, None, probe_keys=Path('/unused'), test_identity=test_identity)


if __name__ == '__main__':
    unittest.main()
