"""Configurable IPv6 source grouping and coherent reload of live admission state.

IPv6 loopback sockets and sealed child handoffs are real; child processes,
root-owned configuration reads and status publication are isolated fixtures.
"""
from collections import OrderedDict
from dataclasses import replace
import errno
import ipaddress
import os
from pathlib import Path
import pwd
import socket
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src/hotstone-login'))
import listener_runtime as runtime
from admission import Admission, administrator_peer, source_bucket, source_key
from setup_config import Settings, effective_settings


PREFIX = b'SSH-2.0-Fixture\r\n' + b'\0\0\0\x0c\x0a\x14' + b'\0' * 10


class SourcePrefixConfigTests(unittest.TestCase):
    def setUp(self):
        account = pwd.getpwuid(os.getuid())
        self.settings = Settings(account.pw_name, '127.0.0.1', 2223, Path('/fixture.pub'), banner='')

    def test_old_configuration_uses_unchanged_48_default(self):
        legacy = self.settings.dump().replace(b'source_ipv6_prefix_length = 48\n', b'')
        self.assertEqual(self.settings.source_ipv6_prefix_length, 48)
        self.assertEqual(Settings.from_bytes(legacy).source_ipv6_prefix_length, 48)

    def test_integer_prefixes_round_trip_without_resource_capping(self):
        for prefix in (1, 48, 56, 64, 128):
            with self.subTest(prefix=prefix):
                original = replace(self.settings, source_ipv6_prefix_length=prefix)
                self.assertEqual(Settings.from_bytes(original.dump()), original)
                self.assertEqual(effective_settings(original).source_ipv6_prefix_length, prefix)

    def test_invalid_python_values_are_rejected(self):
        for prefix in (0, -1, 129, True, False, 64.0, '64', None, [], {}):
            with self.subTest(prefix=prefix), self.assertRaises(ValueError):
                replace(self.settings, source_ipv6_prefix_length=prefix).validate()

    def test_invalid_toml_types_and_ranges_are_rejected(self):
        for literal in (b'0', b'-1', b'129', b'true', b'false', b'64.0', b'"64"', b'[]', b'{}'):
            with self.subTest(literal=literal), self.assertRaises(ValueError):
                Settings.from_bytes(self.settings.dump().replace(
                    b'source_ipv6_prefix_length = 48', b'source_ipv6_prefix_length = ' + literal))

    def test_admin_networks_and_prefix_remain_independent(self):
        configured = replace(self.settings, source_ipv6_prefix_length=64,
                             admin_networks=('2001:db8:1234:1::1/128',))
        loaded = Settings.from_bytes(configured.dump())
        self.assertEqual(loaded, configured)
        networks = [ipaddress.ip_network(entry) for entry in loaded.admin_networks]
        self.assertTrue(administrator_peer('2001:db8:1234:1::1', networks))
        self.assertFalse(administrator_peer('2001:db8:1234:1::2', networks))


class SourcePrefixAdmissionTests(unittest.TestCase):
    def test_default_48_combines_neighbor_64s_but_64_separates_them(self):
        first, second = '2001:db8:1234:1::1', '2001:db8:1234:2::1'
        self.assertEqual(source_key(first), source_key(second))
        self.assertNotEqual(source_key(first, 64), source_key(second, 64))

    def test_56_groups_only_the_selected_network(self):
        self.assertEqual(source_key('2001:db8:1234:12::1', 56),
                         source_key('2001:db8:1234:fe::1', 56))
        self.assertNotEqual(source_key('2001:db8:1234:12::1', 56),
                            source_key('2001:db8:1234:100::1', 56))

    def test_128_separates_individual_ipv6_addresses(self):
        self.assertNotEqual(source_key('2001:db8::1', 128), source_key('2001:db8::2', 128))
        self.assertEqual(source_key('fe80::1%test', 128), 'fe80::1/128')

    def test_minimum_prefix_is_a_real_network(self):
        self.assertEqual(source_key('2001:db8::1', 1), '::/1')
        self.assertEqual(source_key('8000::1', 1), '8000::/1')

    def test_ipv4_and_mapped_ipv4_keep_32_at_every_selected_prefix(self):
        for prefix in (1, 48, 56, 64, 128):
            with self.subTest(prefix=prefix):
                self.assertEqual(source_key('192.0.2.9', prefix), '192.0.2.9/32')
                self.assertEqual(source_key('::ffff:192.0.2.9', prefix), '192.0.2.9/32')
                self.assertNotEqual(source_key('192.0.2.9', prefix), source_key('192.0.2.10', prefix))

    def test_direct_grouping_and_admission_reject_invalid_prefix(self):
        for prefix in (0, 129, True, False, '64', 64.0):
            with self.subTest(prefix=prefix):
                with self.assertRaises(ValueError):
                    source_key('2001:db8::1', prefix)
                with self.assertRaises(ValueError):
                    source_bucket('2001:db8::1', True, prefix)
                with self.assertRaises(ValueError):
                    Admission(source_ipv6_prefix_length=prefix)

    def test_admin_class_is_separate_at_each_prefix(self):
        peer = '2001:db8:1234:1::1'
        for prefix in (1, 48, 56, 64, 128):
            with self.subTest(prefix=prefix):
                self.assertNotEqual(source_bucket(peer, True, prefix), source_bucket(peer, False, prefix))

    def test_reload_rebuckets_handshakes_staged_and_authenticated_connections(self):
        gate = Admission(source_ipv6_prefix_length=48)
        peers = {1: '2001:db8:1234:1::1', 2: '2001:db8:1234:2::1', 3: '2001:db8:1234:3::1'}
        gate.start(1, source_bucket(peers[1], False), peer=peers[1])
        gate.stage(2, source_bucket(peers[2], False), peer=peers[2])
        gate.start(3, source_bucket(peers[3], False), peer=peers[3])
        gate.authenticated(3)
        gate.reclassify([], 64)
        self.assertEqual(gate.source_ipv6_prefix_length, 64)
        self.assertEqual(gate.pending, {key: source_bucket(peers[key], False, 64) for key in (1, 2)})
        self.assertEqual(gate.connections, {key: source_bucket(peers[key], False, 64) for key in (1, 3)})
        self.assertEqual(gate.peers, peers)
        self.assertEqual(gate.trusted, set())

    def test_narrower_groups_allow_a_different_subnet_handshake(self):
        gate = Admission()
        first, second = '2001:db8:1234:1::1', '2001:db8:1234:2::1'
        gate.start(1, source_bucket(first, False), peer=first)
        self.assertFalse(gate.can_promote(source_bucket(second, False)))
        gate.reclassify([], 64)
        self.assertFalse(gate.can_promote(source_bucket(first, False, 64)))
        self.assertTrue(gate.can_promote(source_bucket(second, False, 64)))

    def test_wider_groups_retain_existing_connections_and_enforce_new_limits(self):
        gate = Admission(source_ipv6_prefix_length=64)
        for ident in range(1, 5):
            peer = f'2001:db8:1234:{ident}::1'
            gate.start(ident, source_bucket(peer, False, 64), peer=peer)
        gate.reclassify([], 48)
        shared = source_bucket('2001:db8:1234:ffff::1', False, 48)
        self.assertEqual(len(gate.pending), 4)
        self.assertEqual(len(gate.connections), 4)
        self.assertEqual(set(gate.pending.values()), {shared})
        self.assertEqual(gate.allow(shared), (False, 'source_preauth_limit'))
        self.assertFalse(gate.can_promote(shared))

    def test_actual_prefix_change_resets_only_ipv6_penalties(self):
        gate = Admission()
        ipv6_public = source_bucket('2001:db8:1234::1', False)
        ipv6_admin = source_bucket('2001:db8:5678::1', True)
        ipv4_public = source_bucket('192.0.2.1', False)
        ipv4_admin = source_bucket('::ffff:192.0.2.2', True)
        for index, key in enumerate((ipv6_public, ipv4_public, ipv6_admin, ipv4_admin)):
            gate.failures[key] = (100 + index, 4, 200 + index)
        ipv4 = OrderedDict((key, value) for key, value in gate.failures.items()
                           if key in (ipv4_public, ipv4_admin))
        self.assertEqual(gate.reclassify([], 64), 2)
        self.assertEqual(gate.failures, ipv4)

    def test_unchanged_prefix_retains_penalty_history_including_order(self):
        gate = Admission()
        gate.failures[source_bucket('2001:db8::1', False)] = (100, 4, 200)
        gate.failures[source_bucket('192.0.2.1', True)] = (101, 4, 201)
        before = gate.failures.copy()
        self.assertEqual(gate.reclassify([], 48), 0)
        self.assertEqual(gate.failures, before)
        self.assertEqual(gate.reclassify([]), 0)
        self.assertEqual(gate.failures, before)

    def test_reclassification_uses_current_prefix_if_omitted(self):
        gate = Admission(source_ipv6_prefix_length=64)
        peer = '2001:db8:1234:1::1'
        gate.stage(1, source_bucket(peer, False, 64), peer=peer)
        gate.reclassify([ipaddress.ip_network(peer + '/128')])
        self.assertEqual(gate.pending[1], source_bucket(peer, True, 64))
        self.assertEqual(gate.trusted, {1})
        self.assertEqual(gate.source_ipv6_prefix_length, 64)

    def test_invalid_reclassification_keeps_all_prior_state(self):
        gate = Admission()
        peer = '2001:db8:1234::1'
        source = source_bucket(peer, False)
        gate.start(1, source, peer=peer)
        gate.failures[source] = (100, 4, 200)
        before = (gate.pending.copy(), gate.connections.copy(), gate.failures.copy(), gate.peers.copy())
        with self.assertRaises(ValueError):
            gate.reclassify([ipaddress.ip_network(peer + '/128')], True)
        self.assertEqual((gate.pending, gate.connections, gate.failures, gate.peers), before)
        self.assertEqual(gate.trusted, set())
        self.assertEqual(gate.source_ipv6_prefix_length, 48)

    def test_post_reload_failure_uses_new_bucket(self):
        gate = Admission(clock=lambda: 100)
        peer = '2001:db8:1234:1::1'
        old_source = source_bucket(peer, False)
        gate.stage(1, old_source, peer=peer)
        gate.reclassify([], 64)
        gate.end(1)
        self.assertNotIn(old_source, gate.failures)
        self.assertEqual(gate.failures[source_bucket(peer, False, 64)], (100, 1, 0))


class SourcePrefixListenerTests(unittest.TestCase):
    def setUp(self):
        listener = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        try:
            listener.bind(('::1', 0))
            listener.listen()
        except OSError as error:
            listener.close()
            if error.errno in (errno.EAFNOSUPPORT, errno.EPROTONOSUPPORT, errno.EADDRNOTAVAIL):
                self.skipTest('IPv6 loopback is unavailable')
            raise
        self.addCleanup(listener.close)
        self.settings = Settings(pwd.getpwuid(os.getuid()).pw_name, '::1', listener.getsockname()[1],
                                 Path('/fixture.pub'), banner='')
        args = SimpleNamespace(settings=Path('/not-read/active.toml'), library=Path('/not-loaded/library.so'))
        for name in ('write_status', 'log', 'CodeIdentity'):
            patcher = patch.object(runtime, name)
            value = patcher.start()
            self.addCleanup(patcher.stop)
            if name == 'write_status':
                self.writer = value
            elif name == 'log':
                self.logger = value
            else:
                value.return_value.sha256 = 'f' * 64
        self.supervisor = runtime.ListenerSupervisor(args, self.settings.dump(), listener=listener)
        self.addCleanup(self.supervisor.close)

    def connect(self, payload=PREFIX):
        client = socket.create_connection(('::1', self.settings.port), timeout=1)
        self.addCleanup(client.close)
        if payload:
            client.sendall(payload)
        self.supervisor.accept()
        ident = ('preflight', self.supervisor.preflight_sequence)
        events = runtime.selectors.EVENT_WRITE | (runtime.selectors.EVENT_READ if payload else 0)
        self.supervisor._preflight_event(ident, events)
        return ident

    def spawn(self, pid):
        self.connect()
        child = Mock(pid=pid)
        child.poll.return_value = None
        with patch.object(runtime.subprocess, 'Popen', return_value=child):
            self.supervisor._promote_ready()
        self.assertIn(pid, self.supervisor.children)
        return child

    def reload(self, candidate):
        with patch.object(runtime, 'trusted_file', return_value=candidate.dump()):
            return self.supervisor.reload()

    def test_new_connections_and_status_use_selected_prefix(self):
        self.assertTrue(self.reload(replace(self.settings, source_ipv6_prefix_length=128)))
        ident = self.connect()
        expected = 'public:::1/128'
        self.assertEqual(self.supervisor.preflights[ident]['source'], expected)
        self.assertEqual(self.supervisor.gate.pending[ident], expected)
        self.assertEqual(self.supervisor.gate.source_ipv6_prefix_length, 128)
        self.assertEqual(self.writer.call_args.args[1]['source_ipv6_prefix_length'], 128)

    def test_reload_rebuckets_both_preflight_states_and_retains_all_brokers(self):
        authenticated = self.spawn(501001)
        self.supervisor.gate.authenticated(authenticated.pid)
        pending = self.spawn(501002)
        ready = self.connect()
        silent = self.connect(b'')
        listener = self.supervisor.listener
        self.assertTrue(self.reload(replace(self.settings, source_ipv6_prefix_length=128)))
        expected = source_bucket('::1', False, 128)
        self.assertIs(self.supervisor.listener, listener)
        self.assertEqual(set(self.supervisor.children), {authenticated.pid, pending.pid})
        self.assertEqual(set(self.supervisor.gate.connections), {authenticated.pid, pending.pid})
        self.assertEqual(set(self.supervisor.gate.pending), {pending.pid, ready, silent})
        self.assertEqual(set(self.supervisor.gate.connections.values()), {expected})
        self.assertEqual(set(self.supervisor.gate.pending.values()), {expected})
        self.assertTrue(self.supervisor.preflights[ready]['ready'])
        self.assertFalse(self.supervisor.preflights[silent]['ready'])
        for record in self.supervisor.preflights.values():
            self.assertEqual(record['source'], expected)
        with patch.object(runtime.subprocess, 'Popen') as spawn:
            self.supervisor._promote_ready()
            spawn.assert_not_called()
        authenticated.terminate.assert_not_called()
        pending.terminate.assert_not_called()

    def test_admin_network_reload_also_updates_preflight_source_before_promotion(self):
        child = self.spawn(501003)
        waiting = self.connect()
        candidate = replace(self.settings, admin_networks=('::1/128',))
        self.assertTrue(self.reload(candidate))
        expected = source_bucket('::1', True)
        self.assertEqual(self.supervisor.gate.trusted, {child.pid, waiting})
        self.assertEqual(self.supervisor.preflights[waiting]['source'], expected)
        self.assertEqual(self.supervisor.gate.pending[waiting], expected)
        with patch.object(runtime.subprocess, 'Popen') as spawn:
            self.supervisor._promote_ready()
            spawn.assert_not_called()
        child.terminate.assert_not_called()

    def test_prefix_reload_records_ipv6_penalty_reset_but_preserves_ipv4(self):
        gate = self.supervisor.gate
        ipv6, ipv4 = source_bucket('::1', False), source_bucket('::ffff:192.0.2.1', False)
        gate.failures[ipv6] = (100, 4, 200)
        gate.failures[ipv4] = (100, 4, 200)
        self.assertTrue(self.reload(replace(self.settings, source_ipv6_prefix_length=128)))
        self.assertEqual(gate.failures, {ipv4: (100, 4, 200)})
        self.logger.assert_any_call('source_ipv6_prefix_reconfigured', previous=48, current=128,
                                    discarded_ipv6_penalty_groups=1)

    def test_ordinary_reload_does_not_reset_or_log_prefix_change(self):
        key = source_bucket('::1', False)
        self.supervisor.gate.failures[key] = (100, 4, 200)
        self.assertTrue(self.reload(replace(self.settings, sftp=False)))
        self.assertEqual(self.supervisor.gate.failures, {key: (100, 4, 200)})
        self.assertNotIn('source_ipv6_prefix_reconfigured', [c.args[0] for c in self.logger.call_args_list])

    def test_rejected_status_publication_keeps_sources_penalties_and_prefix(self):
        ident = self.connect()
        gate = self.supervisor.gate
        source = source_bucket('::1', False)
        gate.failures[source] = (100, 4, 200)
        self.writer.side_effect = OSError(errno.ENOSPC, 'fixture full filesystem')
        self.assertFalse(self.reload(replace(self.settings, source_ipv6_prefix_length=128,
                                            admin_networks=('::1/128',))))
        self.assertEqual(self.supervisor.settings, self.settings)
        self.assertEqual(gate.source_ipv6_prefix_length, 48)
        self.assertEqual(gate.pending[ident], source)
        self.assertEqual(self.supervisor.preflights[ident]['source'], source)
        self.assertEqual(gate.failures, {source: (100, 4, 200)})
        self.assertEqual(gate.trusted, set())

    def test_invalid_prefix_reload_leaves_working_sources_unchanged(self):
        ident = self.connect()
        before = self.supervisor.preflights[ident]['source']
        self.assertFalse(self.reload(replace(self.settings, source_ipv6_prefix_length=0)))
        self.assertEqual(self.supervisor.settings, self.settings)
        self.assertEqual(self.supervisor.gate.pending[ident], before)
        self.assertEqual(self.supervisor.preflights[ident]['source'], before)


if __name__ == '__main__':
    unittest.main()
