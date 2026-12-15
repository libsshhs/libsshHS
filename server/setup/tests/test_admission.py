"""Deterministic admission limits; no network or root actions."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src/hotstone-login'))
from admission import Admission, source_key


class AdmissionTests(unittest.TestCase):
    def setUp(self):
        self.now = 100.0
        self.gate = Admission(8, 2, 16, clock=lambda: self.now, random=lambda _: 99)

    def test_ip_aggregation_prevents_ipv6_address_rotation_within_prefix(self):
        self.assertEqual(source_key('2001:db8::1'), source_key('2001:db8::ffff'))
        self.assertEqual(source_key('::ffff:192.0.2.1'), source_key('192.0.2.1'))
        self.assertNotEqual(source_key('192.0.2.1'), source_key('192.0.2.2'))

    def test_per_source_limit_only_counts_pending_authentication(self):
        for pid in (1, 2):
            self.gate.start(pid, 'source')
        self.assertEqual(self.gate.allow('source'), (False, 'source_preauth_limit'))
        self.gate.authenticated(1)
        self.assertTrue(self.gate.allow('source')[0])
        self.assertEqual(len(self.gate.connections), 2)

    def test_total_pending_limit_is_enforced_across_sources(self):
        for pid in range(8):
            self.gate.start(pid, str(pid))
        self.assertEqual(self.gate.allow('new'), (False, 'preauth_limit'))

    def test_established_sessions_do_not_exhaust_preauthentication_budget(self):
        for pid in range(15):
            self.gate.start(pid, str(pid))
            self.gate.authenticated(pid)
        self.assertTrue(self.gate.allow('new')[0])
        self.gate.start(16, 'last')
        self.gate.authenticated(16)
        self.assertEqual(self.gate.allow('new'), (False, 'connection_limit'))

    def test_no_random_early_drop_rejects_legitimate_sources(self):
        self.gate.random = lambda _: 0
        self.gate.start(1, 'a')
        self.assertTrue(self.gate.allow('c')[0])
        self.gate.start(2, 'b')
        self.assertTrue(self.gate.allow('c')[0])

    def test_repeated_failed_connections_receive_expiring_penalty(self):
        for pid in range(4):
            self.gate.start(pid, 'source')
            self.gate.end(pid)
        self.assertEqual(self.gate.allow('source'), (False, 'source_penalty'))
        self.now += 16
        self.assertTrue(self.gate.allow('source')[0])

    def test_failure_window_resets_and_success_clears_history(self):
        for pid in range(3):
            self.gate.start(pid, 'source')
            self.gate.end(pid)
        self.now += 601
        self.gate.start(4, 'source')
        self.gate.end(4)
        self.assertEqual(self.gate.failures['source'][1], 1)
        self.gate.start(5, 'source')
        self.gate.authenticated(5)
        self.assertNotIn('source', self.gate.failures)
        self.gate.end(5)
        self.assertNotIn('source', self.gate.failures)

    def test_attack_source_history_has_fixed_memory_bound(self):
        for pid in range(5000):
            self.gate.start(pid, str(pid))
            self.gate.end(pid)
        self.assertEqual(len(self.gate.failures), 4096)
        self.assertEqual(len(self.gate.pending), 0)
        self.assertEqual(len(self.gate.connections), 0)


if __name__ == '__main__':
    unittest.main()
