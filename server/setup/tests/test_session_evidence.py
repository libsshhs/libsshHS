"""Private authenticated evidence, real ancestor binding and PID-reuse regressions."""
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src/hotstone-login'))
import session_evidence as evidence
from evidence_fixture import EvidenceFixture


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.fixture = EvidenceFixture(temp.name)
        self.patches = self.fixture.patches()
        self.addCleanup(self.patches.close)
        self.path = self.fixture.directory / '40.json'

    def test_root_private_record_binds_live_monitor_and_connection(self):
        self.assertEqual(evidence.read(40), self.fixture.value)
        self.assertEqual(evidence.authenticated_ancestor(self.fixture.service, pid=50), self.fixture.value)
        self.assertNotEqual(self.fixture.value['connection'], self.fixture.service['InvocationID'])

    def test_publish_copies_only_fixed_evidence_and_creates_private_file(self):
        self.path.unlink()
        with patch.object(evidence.os, 'geteuid', return_value=0), patch.object(evidence.os, 'getpid', return_value=40):
            path = evidence.publish({**self.fixture.value, 'env': {'SSH_CONNECTION': 'forged'}, 'untrusted': 'ignored'})
        self.assertEqual(path, self.path)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(evidence.read(40), self.fixture.value)

    def test_unprivileged_monitor_cannot_publish(self):
        with patch.object(evidence.os, 'geteuid', return_value=1000), self.assertRaises(PermissionError):
            evidence.publish(self.fixture.value)

    def test_publisher_requires_existing_private_root_runtime_directory(self):
        self.fixture.directory.parent.chmod(0o755)
        with patch.object(evidence.os, 'geteuid', return_value=0), self.assertRaises(PermissionError):
            evidence.publish(self.fixture.value)

    def test_private_modes_and_all_parent_directories_are_checked(self):
        for path, mode in ((self.path, 0o640), (self.fixture.directory, 0o750),
                           (self.fixture.directory.parent, 0o777), (self.fixture.root / 'run', 0o777)):
            with self.subTest(path=path):
                before = path.stat().st_mode & 0o777
                path.chmod(mode)
                try:
                    with self.assertRaises(PermissionError):
                        evidence.read(40)
                finally:
                    path.chmod(before)

    def test_record_owner_must_be_privileged(self):
        fake = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=os.getuid() + 1, st_nlink=1)
        with patch.object(evidence.os, 'fstat', return_value=fake), self.assertRaises(PermissionError):
            evidence.read(40)

    def test_symlink_hardlink_and_nonregular_record_are_rejected(self):
        original = self.path.read_text()
        target = self.fixture.root / 'outside.json'
        target.write_text(original)
        target.chmod(0o600)
        for kind in ('symlink', 'hardlink', 'fifo'):
            with self.subTest(kind=kind):
                self.path.unlink()
                if kind == 'symlink':
                    self.path.symlink_to(target)
                elif kind == 'hardlink':
                    os.link(target, self.path)
                else:
                    os.mkfifo(self.path, 0o600)
                with self.assertRaises(OSError):
                    evidence.read(40)
        self.path.unlink()

    def test_symlinked_runtime_parent_is_rejected(self):
        parent = self.fixture.directory.parent
        moved = parent.with_name('moved-private-runtime')
        parent.rename(moved)
        parent.symlink_to(moved, target_is_directory=True)
        with self.assertRaises(PermissionError):
            evidence.read(40)

    def test_field_types_unknown_fields_and_duplicate_keys_are_rejected(self):
        for key, value in (('uid', True), ('uid', 0), ('pid', '40'), ('start_ticks', 4000.0),
                           ('usec', False), ('connection', []), ('invocation', '0' * 32),
                           ('user', 'root'), ('user', 'bad\nname'), ('peer', 'not-an-ip')):
            with self.subTest(key=key, value=value):
                self.fixture.record(**{key: value})
                with self.assertRaises((ValueError, PermissionError)):
                    evidence.read(40)
        for text in ('[]', json.dumps({**self.fixture.value, 'extra': True}),
                     '{"pid": 40, ' + json.dumps(self.fixture.value)[1:]):
            self.path.write_text(text)
            with self.assertRaises(ValueError):
                evidence.read(40)

    def test_oversized_record_is_rejected_before_parsing(self):
        self.path.write_text(' ' * 8193)
        with self.assertRaisesRegex(ValueError, 'too large'):
            evidence.read(40)

    def test_boot_future_timestamp_and_stale_ticks_are_rejected(self):
        for changes in ({'boot': '99999999-2222-4333-8444-555555555555'}, {'boot': 'not-a-boot'},
                        {'usec': 2**63 - 1}, {'start_ticks': 3999}, {'pid': 41}):
            with self.subTest(changes=changes):
                value = {**self.fixture.value, **changes}
                self.path.write_text(json.dumps(value))
                with self.assertRaises(PermissionError):
                    evidence.read(40)

    def test_monitor_must_remain_live_with_all_root_uids(self):
        for changes in ({'uid': 1000}, {'uid': [0, 0, 1000, 0]}, {'state': 'Z'}, {'ticks': 5000}):
            with self.subTest(changes=changes):
                self.fixture.process(40, 30, **changes)
                with self.assertRaises(PermissionError):
                    evidence.read(40)

    def test_record_for_unrelated_live_monitor_is_not_ancestry_evidence(self):
        self.fixture.process(45, 30, uid=1000)
        self.assertIsNone(evidence.authenticated_ancestor(self.fixture.service, pid=50))

    def test_supervisor_must_be_an_ancestor_and_remain_root(self):
        self.fixture.process(30, 1)
        self.assertIsNone(evidence.authenticated_ancestor(self.fixture.service, pid=50))
        self.fixture.process(30, 20)
        self.fixture.process(20, 1, uid=1000)
        with self.assertRaises(PermissionError):
            evidence.authenticated_ancestor(self.fixture.service, pid=50)

    def test_invocation_user_and_nss_uid_must_match(self):
        for changes in ({'invocation': 'd' * 32}, {'user': 'mallory'}, {'uid': 1001}):
            with self.subTest(changes=changes):
                self.fixture.record(**changes)
                with self.assertRaises((PermissionError, KeyError)):
                    evidence.authenticated_ancestor(self.fixture.service, pid=50, user='alice')
        self.fixture.record()
        self.fixture.account.pw_uid = 1001
        with self.assertRaises(PermissionError):
            evidence.authenticated_ancestor(self.fixture.service, pid=50)

    def test_service_state_or_identity_not_current_is_rejected(self):
        for changes in ({'LoadState': 'not-found'}, {'ActiveState': 'inactive'}, {'User': 'alice'},
                        {'InvocationID': ''}, {'InvocationID': 'x' * 32}, {'MainPID': '0'}, {'MainPID': '1'}):
            with self.subTest(changes=changes):
                self.assertIsNone(evidence.authenticated_ancestor({**self.fixture.service, **changes}, pid=50))

    def test_reparenting_during_validation_cannot_reuse_old_chain(self):
        original = evidence.read
        def reparent(pid, **kwargs):
            value = original(pid, **kwargs)
            self.fixture.process(45, 30, uid=1000)
            return value
        with patch.object(evidence, 'read', side_effect=reparent), self.assertRaisesRegex(PermissionError, 'ancestry changed'):
            evidence.authenticated_ancestor(self.fixture.service, pid=50)

    def test_pid_reuse_during_root_identity_check_is_rejected(self):
        original = evidence._process
        count = 0
        def reused(pid, proc):
            nonlocal count
            result = original(pid, proc)
            count += 1
            return {**result, 'start_ticks': result['start_ticks'] + (1 if count > 1 else 0)}
        with patch.object(evidence, '_process', side_effect=reused), self.assertRaises(PermissionError):
            evidence.read(40)

    def test_ancestry_cycle_returns_no_proof(self):
        self.fixture.process(49, 50)
        self.assertIsNone(evidence.authenticated_ancestor(self.fixture.service, pid=50))


if __name__ == '__main__':
    unittest.main()
