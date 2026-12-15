"""Bounded initial SSH admission, exact transcript replay, and worker budgets."""
from dataclasses import replace
import os
from pathlib import Path
import pwd
import selectors
import socket
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src/hotstone-login'))
from admission import Admission, source_key
import listener_runtime as runtime
from preauth import IDENTIFICATION, INITIAL_TIMEOUT, MAX_PACKET, MAX_PREFIX, Replay, ready
from setup_config import Settings, effective_settings


def packet(payload=b'\x14' + bytes(16)):
    padding = 4 + (-(4 + 1 + len(payload) + 4) % 8)
    body = bytes([padding]) + payload + bytes(padding)
    return len(body).to_bytes(4, 'big') + body


PREFIX = b'SSH-2.0-Fixture\r\n' + packet()


class PrefixTests(unittest.TestCase):
    def test_fragmented_input_only_ready_at_complete_kexinit(self):
        for end in range(len(PREFIX)):
            self.assertFalse(ready(PREFIX[:end]))
        self.assertTrue(ready(PREFIX))

    def test_no_root_parse_of_algorithm_or_key_payload(self):
        # Policy/algorithm parsing remains in the unprivileged native parser.
        self.assertTrue(ready(b'SSH-2.0-Fixture\n' + packet(b'\x14opaque native payload')))

    def test_oversize_or_invalid_identification_rejected(self):
        for ident in (b'x' * 255, b'SSH-1.0-old\n', b'SSH-2.0-\n', b'HTTP/1.1 200\n',
                      b'SSH-2.0-bad\x00\n', b'SSH-2.0-' + b'x' * 247 + b'\n'):
            with self.subTest(ident=ident[:25]), self.assertRaises(ValueError):
                ready(ident)

    def test_ancillary_packets_before_kex_are_replayed_without_root_payload_parsing(self):
        value = (b'SSH-2.0-Fixture\n' + packet(b'\x02\0\0\0\0')
                 + packet(b'\x04\0\0\0\0\0\0\0\0\0') + packet())
        self.assertTrue(ready(value))
        self.assertEqual(Replay(value).read(len(value), lambda _: self.fail()), value)

    def test_ancillary_count_and_cumulative_size_remain_bounded(self):
        with self.assertRaises(ValueError):
            ready(b'SSH-2.0-Fixture\n' + packet(b'\x02') * 65 + packet())
        huge = (MAX_PACKET - 4).to_bytes(4, 'big') + bytes([4, 2]) + bytes(MAX_PACKET - 6)
        with self.assertRaises(ValueError):
            ready(b'SSH-2.0-' + b'x' * 244 + b'\r\n' + huge + packet())

    def test_bad_packet_lengths_rejected_before_body_allocation(self):
        for length in (0, 1, 11, 13, MAX_PACKET, 0xffffffff):
            with self.subTest(length=length), self.assertRaises(ValueError):
                ready(b'SSH-2.0-Fixture\n' + length.to_bytes(4, 'big'))

    def test_padding_and_initial_message_type_checked(self):
        for padding, message in ((3, 20), (12, 20), (10, 5), (10, 0)):
            with self.subTest(padding=padding, message=message), self.assertRaises(ValueError):
                ready(b'SSH-2.0-Fixture\n' + b'\0\0\0\x0c' + bytes([padding, message]))

    def test_maximum_native_packet_is_bounded_and_accepted(self):
        wire = (MAX_PACKET - 4).to_bytes(4, 'big') + bytes([4, 20]) + bytes(MAX_PACKET - 6)
        self.assertEqual(len(wire), MAX_PACKET)
        self.assertTrue(ready(b'SSH-2.0-Fixture\n' + wire))

    def test_replay_preserves_all_bytes_including_pipelined_next_packet(self):
        prefix = PREFIX + b'next-packet-fragment'
        replay = Replay(prefix)
        received = bytearray()
        for _ in range(len(prefix)):
            received.extend(replay.read(1, lambda _: self.fail('socket read before replay exhausted')))
        self.assertEqual(received, prefix)
        self.assertEqual(replay.read(8, lambda size: b'new-data'), b'new-data')

    def test_replay_suppresses_exact_identifier_even_across_callback_splits(self):
        for cut in range(1, len(IDENTIFICATION)):
            with self.subTest(cut=cut):
                replay = Replay(PREFIX)
                output = []
                replay.write(IDENTIFICATION[:cut], output.append)
                replay.write(IDENTIFICATION[cut:] + b'native-kexinit', output.append)
                replay.write(b'encrypted', output.append)
                self.assertEqual(b''.join(output), b'native-kexinitencrypted')

    def test_identification_mismatch_fails_before_emitting_any_native_bytes(self):
        output = []
        with self.assertRaisesRegex(ValueError, 'differs from preflight'):
            Replay(PREFIX).write(b'SSH-2.0-Other\r\n', output.append)
        self.assertEqual(output, [])

    def test_legacy_direct_broker_still_emits_its_identifier(self):
        output = []
        Replay().write(IDENTIFICATION, output.append)
        self.assertEqual(output, [IDENTIFICATION])

    def test_incomplete_oversize_and_wrong_type_replay_fail_closed(self):
        for value in (b'SSH-', b'x' * (MAX_PREFIX + 1), 'text'):
            with self.subTest(value=str(value)[:20]), self.assertRaises(ValueError):
                Replay(value)


class AdmissionBudgetTests(unittest.TestCase):
    def test_ipv6_rotation_within_whole_48_is_one_source(self):
        self.assertEqual(source_key('2001:db8:1234:1::1'), source_key('2001:db8:1234:ffff::1'))
        self.assertNotEqual(source_key('2001:db8:1234::1'), source_key('2001:db8:1235::1'))
        self.assertEqual(source_key('::ffff:192.0.2.1'), source_key('192.0.2.1'))

    def test_64_cheap_entries_are_not_64_expensive_workers(self):
        gate = Admission()
        for ident in range(64):
            self.assertTrue(gate.allow(str(ident))[0])
            gate.stage(('staged', ident), str(ident))
        self.assertEqual(gate.connections, {})
        for ident in range(8):
            self.assertTrue(gate.can_promote(str(ident)))
            gate.promote(('staged', ident), ident)
        self.assertFalse(gate.can_promote('63'))
        self.assertEqual((len(gate.pending), len(gate.connections)), (64, 8))

    def test_four_rotating_sources_cannot_take_all_eight_workers(self):
        gate = Admission()
        for source in ('a', 'b', 'c', 'd'):
            for i in range(4):
                gate.stage((source, i), source)
            self.assertTrue(gate.can_promote(source))
            gate.promote((source, 0), source)
            self.assertFalse(gate.can_promote(source))
        self.assertTrue(gate.allow('admin')[0])
        self.assertTrue(gate.can_promote('admin'))

    def test_authentication_releases_source_handshake_slot(self):
        gate = Admission()
        gate.start(1, 'source')
        self.assertFalse(gate.can_promote('source'))
        gate.authenticated(1)
        self.assertTrue(gate.can_promote('source'))
        self.assertEqual(gate.connections, {1: 'source'})

    def test_expensive_capacity_stays_at_sixteen_after_authentication(self):
        gate = Admission()
        for ident in range(16):
            gate.start(ident, str(ident))
            gate.authenticated(ident)
        self.assertFalse(gate.can_promote('new'))
        self.assertEqual(gate.allow('new'), (False, 'connection_limit'))

    def test_penalties_grow_and_cap_instead_of_fixed_fifteen_seconds(self):
        now = [1000]
        gate = Admission(clock=lambda: now[0])
        durations = []
        for ident in range(12):
            gate.start(ident, 'source')
            gate.end(ident)
            delay = max(0, gate.failures['source'][2] - now[0])
            durations.append(delay)
            now[0] += delay + 1
        self.assertEqual(durations[:8], [0, 0, 0, 15, 30, 60, 120, 240])
        self.assertEqual(durations[8:], [300] * 4)

    def test_server_capacity_cleanup_does_not_penalize_legitimate_queued_client(self):
        gate = Admission()
        gate.stage('ready', 'source')
        gate.end('ready', penalize=False)
        self.assertEqual(gate.failures, {})

    def test_config_preserves_separate_capacity_and_caps_heavy_workers(self):
        user = pwd.getpwuid(os.getuid()).pw_name
        requested = Settings(user, '127.0.0.1', 2223, Path('/fixture.pub'), max_startups=256,
                             max_connections=1024, max_handshakes=64)
        selected = effective_settings(Settings.from_bytes(requested.dump()))
        self.assertEqual((selected.max_startups, selected.max_connections, selected.max_handshakes), (256, 16, 8))
        self.assertEqual(selected.max_startups_per_source, 4)


class ListenerPreflightTests(unittest.TestCase):
    def setUp(self):
        account = pwd.getpwuid(os.getuid())
        listener = socket.socket()
        listener.bind(('127.0.0.1', 0))
        listener.listen()
        self.settings = Settings(account.pw_name, '127.0.0.1', listener.getsockname()[1], Path('/fixture.pub'), banner='')
        self.args = SimpleNamespace(settings=Path('/unused.toml'), library=Path('/unused.so'))
        logger = patch.object(runtime, 'log')
        self.logger = logger.start()
        self.addCleanup(logger.stop)
        identity_patch = patch.object(runtime, 'CodeIdentity')
        identity_patch.start().return_value.sha256 = 'f' * 64
        self.addCleanup(identity_patch.stop)
        self.supervisor = runtime.ListenerSupervisor(self.args, self.settings.dump(), listener=listener, managed=False)
        self.addCleanup(self.supervisor.close)

    def connect(self, source='127.0.0.2', payload=b''):
        client = socket.create_connection(('127.0.0.1', self.settings.port), timeout=1,
                                          source_address=(source, 0))
        self.addCleanup(client.close)
        if payload:
            client.sendall(payload)
        self.supervisor.accept()
        ident = ('preflight', self.supervisor.preflight_sequence)
        self.supervisor._preflight_event(ident, selectors.EVENT_WRITE | (selectors.EVENT_READ if payload else 0))
        return client, ident

    def test_silent_clients_receive_server_identification_without_any_broker(self):
        with patch.object(runtime.subprocess, 'Popen') as spawn:
            for source in range(2, 6):
                for _ in range(4):
                    client, _ = self.connect(f'127.0.0.{source}')
                    self.assertEqual(client.recv(len(IDENTIFICATION)), IDENTIFICATION)
            self.supervisor._promote_ready()
            spawn.assert_not_called()
        self.assertEqual(len(self.supervisor.preflights), 16)
        self.assertEqual(self.supervisor.gate.connections, {})

    def test_fresh_source_reclaims_slot_from_full_silent_legacy_eight_pool(self):
        self.supervisor.gate.configure(8, 4, 16)
        for source in ('127.0.0.2', '127.0.0.3'):
            for _ in range(4):
                self.connect(source)
        oldest = next(iter(self.supervisor.preflights))
        _, new = self.connect('127.0.0.4', PREFIX)
        self.assertEqual(len(self.supervisor.preflights), 8)
        self.assertNotIn(oldest, self.supervisor.preflights)
        self.assertTrue(self.supervisor.preflights[new]['ready'])
        self.assertEqual(self.supervisor.gate.failures, {})

    def test_same_source_at_limit_cannot_evict_other_peers(self):
        self.supervisor.gate.configure(8, 4, 16)
        for source in ('127.0.0.2', '127.0.0.3'):
            for _ in range(4):
                self.connect(source)
        before = set(self.supervisor.preflights)
        self.connect('127.0.0.2')
        self.assertEqual(set(self.supervisor.preflights), before)

    def test_banner_only_does_not_spawn_and_deadline_is_absolute(self):
        with patch.object(runtime.time, 'monotonic', return_value=100):
            client, ident = self.connect(payload=b'SSH-2.0-Fixture\r\n')
        deadline = self.supervisor.preflights[ident]['deadline']
        with patch.object(runtime.time, 'monotonic', return_value=104):
            client.sendall(b'\0')
            self.supervisor._preflight_event(ident, selectors.EVENT_READ)
        self.assertEqual(self.supervisor.preflights[ident]['deadline'], deadline)
        with patch.object(runtime.subprocess, 'Popen') as spawn, \
             patch.object(runtime.time, 'monotonic', return_value=100 + INITIAL_TIMEOUT + .01):
            self.supervisor.reap()
            self.supervisor._promote_ready()
            spawn.assert_not_called()
        self.assertEqual(self.supervisor.preflights, {})
        self.assertEqual(self.supervisor.gate.failures, {})
        self.assertEqual(self.logger.call_args.kwargs['reason'], 'preflight_kex_timeout')

    def test_receive_buffer_retains_kernel_size_through_real_socket_handoff(self):
        initial = self.supervisor.listener.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
        client, ident = self.connect()
        conn = self.supervisor.preflights[ident]['socket']
        self.assertEqual(conn.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF), initial)
        transferred = []

        def spawn(command, **kwargs):
            # The broker and transport inherit this same kernel TCP socket.
            # Keep a real duplicate beyond the listener's close, rather than
            # replacing getsockopt with an implementation-shaped mock.
            inherited = socket.socket(fileno=os.dup(kwargs['stdin'].fileno()))
            transferred.append(inherited)
            self.addCleanup(inherited.close)
            child = Mock(pid=500801)
            child.poll.return_value = None
            return child

        client.sendall(PREFIX)
        self.supervisor._preflight_event(ident, selectors.EVENT_READ)
        with patch.object(runtime.subprocess, 'Popen', side_effect=spawn):
            self.supervisor._promote_ready()
        self.assertEqual(len(transferred), 1)
        self.assertEqual(conn.fileno(), -1)
        inherited = transferred[0]
        self.assertGreaterEqual(inherited.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF), initial)
        inherited.settimeout(1)
        client.sendall(b'post-handoff diagnostic data')
        self.assertEqual(inherited.recv(64), b'post-handoff diagnostic data')

    def test_repeated_complete_identification_timeouts_do_not_ban_source(self):
        with patch.object(runtime.subprocess, 'Popen') as spawn:
            for attempt in range(6):
                now = 100.0 + attempt * (INITIAL_TIMEOUT + 1)
                with patch.object(runtime.time, 'monotonic', return_value=now):
                    _, ident = self.connect(payload=b'SSH-2.0-WaitsForServerKex\r\n')
                self.assertTrue(self.supervisor.preflights[ident]['identified'])
                self.assertFalse(self.supervisor.preflights[ident]['ready'])
                with patch.object(runtime.time, 'monotonic', return_value=now + INITIAL_TIMEOUT + .01):
                    self.supervisor.reap()
                    self.supervisor._promote_ready()
                self.assertEqual(self.supervisor.preflights, {})
                self.assertEqual(self.supervisor.gate.pending, {})
                self.assertEqual(self.supervisor.gate.failures, {})
                self.assertEqual(self.logger.call_args.kwargs['reason'], 'preflight_kex_timeout')
            spawn.assert_not_called()

    def test_completed_fragmented_identification_gets_same_deadline_without_penalty(self):
        with patch.object(runtime.time, 'monotonic', return_value=100):
            client, ident = self.connect(payload=b'SSH-2.0-Frag')
        record = self.supervisor.preflights[ident]
        self.assertFalse(record['identified'])
        deadline = record['deadline']
        client.sendall(b'mented\r\n')
        with patch.object(runtime.time, 'monotonic', return_value=104):
            self.supervisor._preflight_event(ident, selectors.EVENT_READ)
        self.assertTrue(record['identified'])
        self.assertFalse(record['ready'])
        self.assertEqual(record['deadline'], deadline)
        with patch.object(runtime.time, 'monotonic', return_value=deadline + .01):
            self.supervisor.reap()
        self.assertEqual(self.supervisor.gate.failures, {})

    def test_incomplete_identification_timeout_still_accumulates_source_penalty(self):
        source = None
        for attempt in range(4):
            with patch.object(runtime.time, 'monotonic', return_value=100):
                _, ident = self.connect(payload=b'SSH-2.0-Fragment')
            record = self.supervisor.preflights[ident]
            self.assertFalse(record['identified'])
            source = record['source']
            with patch.object(runtime.time, 'monotonic', return_value=record['deadline'] + .01):
                self.supervisor.reap()
            self.assertEqual(self.supervisor.gate.failures[source][1], attempt + 1)
            self.assertEqual(self.logger.call_args.kwargs['reason'], 'preflight_timeout')
        self.assertEqual(self.supervisor.gate.allow(source), (False, 'source_penalty'))
        self.assertEqual(self.supervisor.gate.connections, {})

    def test_silent_timeout_still_counts_as_failed_attempt(self):
        _, ident = self.connect()
        record = self.supervisor.preflights[ident]
        with patch.object(runtime.time, 'monotonic', return_value=record['deadline'] + .01):
            self.supervisor.reap()
        self.assertEqual(self.supervisor.gate.failures[record['source']][1], 1)
        self.assertEqual(self.logger.call_args.kwargs['reason'], 'preflight_timeout')

    def test_kex_timeout_preserves_existing_failure_history(self):
        _, ident = self.connect(payload=b'SSH-2.0-Fixture\n')
        record = self.supervisor.preflights[ident]
        history = (self.supervisor.gate.clock(), 3, 0)
        self.supervisor.gate.failures[record['source']] = history
        with patch.object(runtime.time, 'monotonic', return_value=record['deadline'] + .01):
            self.supervisor.reap()
        self.assertEqual(self.supervisor.gate.failures[record['source']], history)

    def test_invalid_identifications_are_immediately_rejected_and_penalized(self):
        invalid = (b'SSH-1.0-old\n', b'HTTP/1.1 200\n', b'SSH-2.0-\n',
                   b'SSH-2.0-bad\0\n', b'SSH-2.0-' + b'x' * 247 + b'\n')
        with patch.object(runtime.subprocess, 'Popen') as spawn:
            for index, value in enumerate(invalid):
                with self.subTest(value=value[:24]):
                    self.connect(f'127.0.0.{index + 2}', value)
                    self.supervisor._promote_ready()
                    self.assertEqual(self.supervisor.preflights, {})
                    self.assertEqual(self.supervisor.gate.pending, {})
                    self.assertEqual(self.logger.call_args.kwargs['reason'], 'invalid_preauthentication:ValueError')
            spawn.assert_not_called()
        self.assertEqual(len(self.supervisor.gate.failures), len(invalid))
        self.assertTrue(all(value[1] == 1 for value in self.supervisor.gate.failures.values()))

    def test_peer_eof_after_identification_retains_existing_penalty_policy(self):
        client, ident = self.connect(payload=b'SSH-2.0-Fixture\r\n')
        source = self.supervisor.preflights[ident]['source']
        client.shutdown(socket.SHUT_WR)
        self.supervisor._preflight_event(ident, selectors.EVENT_READ)
        self.assertEqual(self.supervisor.preflights, {})
        self.assertEqual(self.supervisor.gate.failures[source][1], 1)
        self.assertEqual(self.logger.call_args.kwargs['reason'], 'preflight_peer_closed')

    def test_bad_packet_header_rejected_before_worker_and_not_retained(self):
        with patch.object(runtime.subprocess, 'Popen') as spawn:
            self.connect(payload=b'SSH-2.0-Fixture\r\n\xff\xff\xff\xff')
            self.supervisor._promote_ready()
            spawn.assert_not_called()
        self.assertEqual(self.supervisor.preflights, {})
        self.assertEqual(self.supervisor.gate.pending, {})
        self.assertEqual(len(self.supervisor.gate.failures), 1)
        self.assertEqual(next(iter(self.supervisor.gate.failures.values()))[1], 1)
        self.assertEqual(self.logger.call_args.kwargs['reason'], 'invalid_preauthentication:ValueError')

    def test_ready_queue_is_bounded_and_not_penalized_for_worker_pressure(self):
        _, ident = self.connect(payload=PREFIX)
        record = self.supervisor.preflights[ident]
        self.assertTrue(record['ready'])
        with patch.object(runtime.time, 'monotonic', return_value=record['deadline'] + .01):
            self.supervisor.reap()
        self.assertEqual(self.supervisor.gate.failures, {})
        self.assertEqual(self.supervisor.preflights, {})

    def test_spawn_receives_sealed_original_wire_bytes(self):
        captured = {}
        def spawn(command, **kwargs):
            fd = int(command[command.index('--preamble-fd') + 1])
            captured['wire'] = runtime.read_snapshot(os.dup(fd), owner=os.getuid(), maximum=MAX_PREFIX)
            child = Mock(pid=500800)
            child.poll.return_value = None
            return child
        self.connect(payload=PREFIX)
        with patch.object(runtime.subprocess, 'Popen', side_effect=spawn):
            self.supervisor._promote_ready()
        self.assertEqual(captured['wire'], PREFIX)
        self.assertEqual(len(self.supervisor.children), 1)
        self.assertEqual(self.supervisor.preflights, {})


if __name__ == '__main__':
    unittest.main()
