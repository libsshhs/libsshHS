"""Explicit administrator networks reserve capacity without bypassing SSH auth."""
from dataclasses import replace
import ipaddress
import os
from pathlib import Path
import pwd
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src/hotstone-login'))
from admission import Admission, administrator_peer, source_bucket, source_key
from setup_config import Settings, effective_settings


class AdminNetworkConfigTests(unittest.TestCase):
    def setUp(self):
        self.settings = Settings(pwd.getpwuid(os.getuid()).pw_name, '127.0.0.1', 2223, Path('/fixture.pub'))

    def test_empty_default_and_old_configuration_are_compatible(self):
        self.assertEqual(self.settings.admin_networks, ())
        legacy = self.settings.dump().replace(b'admin_networks = []\n', b'')
        self.assertEqual(Settings.from_bytes(legacy).admin_networks, ())

    def test_canonical_networks_round_trip_as_immutable_tuple(self):
        original = replace(self.settings, admin_networks=('192.0.2.9/32', '2001:db8:1234::/48'))
        loaded = Settings.from_bytes(original.dump())
        self.assertEqual(loaded, original)
        self.assertIsInstance(loaded.admin_networks, tuple)
        self.assertEqual(hash(loaded), hash(original))

    def test_invalid_noncanonical_or_global_networks_fail(self):
        for entry in ('0.0.0.0/0', '::/0', '192.0.2.1/24', '192.0.2.1', '2001:DB8::/32',
                      '2001:db8:0::/32', '::ffff:c000:201/128', 'example.com/24', '', True, 42):
            with self.subTest(entry=entry), self.assertRaises(ValueError):
                replace(self.settings, admin_networks=(entry,)).validate()

    def test_duplicate_and_oversize_network_lists_fail(self):
        for entries in (('192.0.2.9/32',) * 2, tuple(f'192.0.2.{i}/32' for i in range(17))):
            with self.assertRaises(ValueError):
                replace(self.settings, admin_networks=entries).validate()

    def test_split_cidrs_cannot_recreate_universal_admin_network(self):
        for entries in (('0.0.0.0/1', '128.0.0.0/1'), ('::/1', '8000::/1')):
            with self.subTest(entries=entries), self.assertRaises(ValueError):
                replace(self.settings, admin_networks=entries).validate()

    def test_wrong_toml_type_fails(self):
        for value in (b'"192.0.2.9/32"', b'false', b'{}', b'[false]'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                Settings.from_bytes(self.settings.dump().replace(b'admin_networks = []', b'admin_networks = ' + value))

    def test_reservations_cannot_disappear_because_small_totals_are_capped(self):
        for field in ('max_startups', 'max_handshakes', 'max_connections'):
            settings = replace(self.settings, admin_networks=('192.0.2.9/32',), **{field: 2},
                               max_startups_per_source=1)
            with self.subTest(field=field), self.assertRaises(ValueError):
                Settings.from_bytes(settings.dump())

    def test_old_high_limits_remain_capped_with_reservations_preserved(self):
        settings = replace(self.settings, max_startups=256, max_handshakes=64, max_connections=4096,
                           admin_networks=('192.0.2.9/32',))
        selected = effective_settings(Settings.from_bytes(settings.dump()))
        self.assertEqual((selected.max_startups, selected.max_handshakes, selected.max_connections), (256, 8, 16))
        self.assertEqual(selected.admin_networks, settings.admin_networks)


class AdminReservationTests(unittest.TestCase):
    def setUp(self):
        self.gate = Admission(64, 4, 16, maximum_handshakes=8, reserved=2)

    def test_classification_uses_actual_peer_not_aggregated_48(self):
        networks = [ipaddress.ip_network('2001:db8:1234::1/128')]
        admin, other = '2001:db8:1234::1', '2001:db8:1234:ffff::1'
        self.assertEqual(source_key(admin), source_key(other))
        self.assertTrue(administrator_peer(admin, networks))
        self.assertFalse(administrator_peer(other, networks))
        self.assertFalse(administrator_peer(admin, []))

    def test_ipv4_mapped_actual_peer_uses_its_ipv4_network(self):
        networks = [ipaddress.ip_network('192.0.2.9/32')]
        self.assertTrue(administrator_peer('::ffff:192.0.2.9', networks))
        self.assertFalse(administrator_peer('::ffff:192.0.2.10', networks))

    def test_untrusted_cannot_consume_two_reserved_cheap_slots(self):
        for ident in range(62):
            self.assertTrue(self.gate.allow(str(ident))[0])
            self.gate.stage(ident, str(ident))
        self.assertEqual(self.gate.allow('unknown'), (False, 'reserved_preauth_capacity'))
        for ident in ('admin1', 'admin2'):
            self.assertTrue(self.gate.allow(ident, trusted=True)[0])
            self.gate.stage(ident, ident, trusted=True)
        self.assertEqual(len(self.gate.pending), 64)
        self.assertEqual(self.gate.allow('admin3', trusted=True), (False, 'preauth_limit'))

    def test_untrusted_cannot_consume_two_reserved_expensive_handshakes(self):
        for ident in range(6):
            self.assertTrue(self.gate.can_promote(str(ident)))
            self.gate.start(ident, str(ident))
        self.assertFalse(self.gate.can_promote('unknown'))
        for ident in ('admin1', 'admin2'):
            self.assertTrue(self.gate.can_promote(ident, trusted=True))
            self.gate.start(ident, ident, trusted=True)
        self.assertFalse(self.gate.can_promote('admin3', trusted=True))
        self.assertEqual(len(self.gate.connections), 8)

    def test_authenticated_untrusted_connections_preserve_two_worker_slots(self):
        for ident in range(14):
            self.gate.start(ident, str(ident))
            self.gate.authenticated(ident)
        self.assertFalse(self.gate.can_promote('unknown'))
        self.assertEqual(self.gate.allow('unknown'), (False, 'reserved_connection_capacity'))
        self.assertTrue(self.gate.can_promote('admin', trusted=True))
        self.assertTrue(self.gate.allow('admin', trusted=True)[0])

    def test_trust_never_bypasses_per_source_limit_or_penalty(self):
        for ident in range(4):
            self.gate.stage(ident, 'shared', trusted=True)
        self.assertEqual(self.gate.allow('shared', trusted=True), (False, 'source_preauth_limit'))
        for ident in range(4):
            self.gate.end(ident)
        self.assertEqual(self.gate.allow('shared', trusted=True), (False, 'source_penalty'))

    def test_trust_never_bypasses_one_active_handshake_per_source(self):
        self.gate.start(1, 'same', trusted=True)
        self.assertFalse(self.gate.can_promote('same', trusted=True))
        self.assertTrue(self.gate.can_promote('different', trusted=True))

    def test_trust_follows_promotion_and_is_cleaned_after_disconnect(self):
        self.gate.stage('stage', 'source', trusted=True, peer='192.0.2.9')
        self.gate.promote('stage', 99)
        self.assertEqual(self.gate.trusted, {99})
        self.assertEqual(self.gate.peers, {99: '192.0.2.9'})
        self.gate.authenticated(99)
        self.assertEqual(self.gate.trusted, {99})
        self.gate.end(99)
        self.assertEqual(self.gate.trusted, set())
        self.assertEqual(self.gate.peers, {})

    def test_reload_reclassifies_exact_peers_without_forgetting_connections(self):
        self.gate.start(1, source_key('2001:db8:1234::1'), peer='2001:db8:1234::1')
        self.gate.stage(2, source_key('2001:db8:1234::2'), peer='2001:db8:1234::2')
        before = dict(self.gate.connections)
        self.gate.reclassify([ipaddress.ip_network('2001:db8:1234::1/128')])
        self.assertEqual(self.gate.trusted, {1})
        self.gate.reclassify([ipaddress.ip_network('2001:db8:1234::2/128')])
        self.assertEqual(self.gate.trusted, {2})
        self.assertEqual(set(self.gate.connections), set(before))
        self.assertEqual(self.gate.connections[1], source_bucket('2001:db8:1234::1', False))

    def test_untrusted_same_48_cannot_consume_admin_source_slot_or_penalty(self):
        public_peer, admin_peer = '2001:db8:1234:ffff::5', '2001:db8:1234:1::1'
        networks = [ipaddress.ip_network(admin_peer + '/128')]
        self.assertEqual(source_key(public_peer), source_key(admin_peer))
        public = source_bucket(public_peer, administrator_peer(public_peer, networks))
        admin = source_bucket(admin_peer, administrator_peer(admin_peer, networks))
        self.assertNotEqual(public, admin)
        self.gate.start(1, public, peer=public_peer)
        for ident in (2, 3, 4):
            self.gate.stage(ident, public, peer=public_peer)
        self.assertTrue(self.gate.allow(admin, trusted=True)[0])
        self.assertTrue(self.gate.can_promote(admin, trusted=True))
        for ident in (1, 2, 3, 4):
            self.gate.end(ident)
        self.assertEqual(self.gate.allow(public), (False, 'source_penalty'))
        self.assertTrue(self.gate.allow(admin, trusted=True)[0])
        self.assertTrue(self.gate.can_promote(admin, trusted=True))

    def test_actually_trusted_neighbors_still_share_safe_source_limits(self):
        first = source_bucket('2001:db8:1234:1::1', True)
        second = source_bucket('2001:db8:1234:2::1', True)
        self.assertEqual(first, second)
        self.gate.start(1, first, trusted=True)
        self.assertFalse(self.gate.can_promote(second, trusted=True))

    def test_invalid_reservation_settings_rejected(self):
        for reserved in (-1, 1, 3):
            with self.assertRaises(ValueError):
                Admission(reserved=reserved)
        with self.assertRaises(ValueError):
            Admission(2, 1, 2, maximum_handshakes=2, reserved=2)


if __name__ == '__main__':
    unittest.main()
