"""Real SQLite fixtures for Debian wtmpdb; no privileged login is fabricated.

The table/Type value are from Debian wtmpdb 0.73.0's sqlite.c and wtmpdb.h.
Only the fixture's temporary path/root ownership boundary is injected. Real
SQLite reads, parameter binding, high-water marks and logout checks execute.
"""
import hashlib
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / 'src' / 'hotstone-login'
sys.path.insert(0, str(SOURCE))
import pam_policy as history

SCHEMA = ('CREATE TABLE wtmp(ID INTEGER PRIMARY KEY, Type INTEGER, User TEXT NOT NULL, '
          'Login INTEGER, Logout INTEGER, TTY TEXT, RemoteHost TEXT, Service TEXT) STRICT')
START = 1797200000000000


class LoginHistoryTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix='hotstone-history-test-')
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / 'wtmp.db'

        def private_path(path, *, missing=False):
            path = Path(path)
            self.assertEqual(path.parent, self.path.parent)
            try:
                return path, path.lstat()
            except FileNotFoundError:
                if missing:
                    return None
                raise

        for target, attribute, replacement in (
                (history, '_trusted_file', private_path),
                (history, '_require_root', lambda: None),
                (history.time, 'time_ns', lambda: START * 1000)):
            context = patch.object(target, attribute, replacement)
            context.start()
            self.addCleanup(context.stop)
        self.create_database()

    def create_database(self):
        with sqlite3.connect(self.path) as connection:
            connection.execute(SCHEMA)

    def insert(self, **changes):
        data = dict(Type=3, User='alice', Login=START + 100, Logout=START + 200,
                    TTY='pts/17', RemoteHost='127.0.0.1', Service='hotstone-login')
        data.update(changes)
        with sqlite3.connect(self.path) as connection:
            result = connection.execute(
                'INSERT INTO wtmp(Type, User, Login, Logout, TTY, RemoteHost, Service) '
                'VALUES (?, ?, ?, ?, ?, ?, ?)',
                tuple(data[key] for key in ('Type', 'User', 'Login', 'Logout', 'TTY', 'RemoteHost', 'Service')))
            return result.lastrowid

    def snapshot(self):
        return history.snapshot_login_history(_path=self.path)

    def verify(self, baseline, **kwargs):
        return history.verify_login_history(baseline, user=kwargs.pop('user', 'alice'),
                                            _path=self.path, **kwargs)

    def fingerprint(self):
        return {file.name: hashlib.sha256(file.read_bytes()).hexdigest()
                for file in self.path.parent.iterdir() if file.is_file()}

    def test_new_completed_real_pty_record_after_high_water_mark_is_accepted_read_only(self):
        self.insert(Login=START - 200, Logout=START - 100)
        baseline = self.snapshot()
        identifier = self.insert()
        before = self.fingerprint()
        result = self.verify(baseline, tty='/dev/pts/17')
        self.assertEqual(result['record_ids'], [identifier])
        self.assertEqual(result['ttys'], ['pts/17'])
        self.assertTrue(result['login_and_logout_recorded'])
        self.assertEqual(self.fingerprint(), before)

    def test_never_created_database_is_baseline_zero_but_must_exist_after_probe(self):
        self.path.unlink()
        before = self.fingerprint()
        baseline = self.snapshot()
        self.assertEqual(baseline.highest_id, 0)
        self.assertIsNone(baseline.identity)
        self.assertEqual(self.fingerprint(), before)
        with self.assertRaises(FileNotFoundError):
            self.verify(baseline)
        self.create_database()
        self.insert()
        self.assertTrue(self.verify(baseline)['login_and_logout_recorded'])

    def test_preexisting_empty_file_is_not_initialized_by_snapshot(self):
        self.path.write_bytes(b'')
        before = self.fingerprint()
        baseline = self.snapshot()
        self.assertEqual(baseline.highest_id, 0)
        self.assertIsNotNone(baseline.identity)
        self.assertEqual(self.fingerprint(), before)
        self.create_database()
        self.insert()
        self.verify(baseline)

    def test_old_rows_and_wrong_identity_transport_type_or_service_are_not_evidence(self):
        for changes in ({'Login': START - 1}, {'User': 'bob'}, {'RemoteHost': '192.0.2.3'},
                        {'Service': 'sshd'}, {'Type': 7}, {'TTY': ''}, {'TTY': 'ssh'},
                        {'TTY': '/dev/pts/17'}, {'TTY': 'pts/../../etc/passwd'}):
            with self.subTest(changes=changes):
                baseline = self.snapshot()
                self.insert(**changes)
                with self.assertRaisesRegex(RuntimeError, 'No new HotStone PTY'):
                    self.verify(baseline)
        baseline = self.snapshot()
        with self.assertRaisesRegex(RuntimeError, 'No new HotStone PTY'):
            self.verify(baseline)

    def test_missing_or_pre_login_logout_cannot_complete_probe(self):
        for logout in (None, START - 1):
            with self.subTest(logout=logout):
                baseline = self.snapshot()
                self.insert(Logout=logout)
                with self.assertRaisesRegex(RuntimeError, 'no completed wtmpdb logout'):
                    self.verify(baseline)

    def test_supplied_pty_selects_the_actual_probe_and_rejects_duplicate_accounting(self):
        baseline = self.snapshot()
        self.insert(TTY='pts/99', Logout=None)
        selected = self.insert()
        self.assertEqual(self.verify(baseline, tty='pts/17')['record_ids'], [selected])
        with self.assertRaisesRegex(RuntimeError, 'No new HotStone PTY'):
            self.verify(baseline, tty='pts/8')
        self.insert()
        with self.assertRaisesRegex(RuntimeError, 'Duplicate history records'):
            self.verify(baseline, tty='pts/17')

    def test_database_rotation_during_probe_cannot_substitute_another_history(self):
        baseline = self.snapshot()
        old = self.path.with_name('before.db')
        self.path.rename(old)
        self.create_database()
        self.insert()
        with self.assertRaisesRegex(RuntimeError, 'rotated during the probe'):
            self.verify(baseline)

    def test_too_many_concurrent_rows_are_rejected_instead_of_guessing(self):
        baseline = self.snapshot()
        with sqlite3.connect(self.path) as connection:
            connection.executemany('INSERT INTO wtmp VALUES (?, 3, ?, ?, ?, ?, ?, ?)',
                                   [(number, 'alice', START + 1, START + 2, f'pts/{number}',
                                     '127.0.0.1', 'hotstone-login') for number in range(1, 130)])
        with self.assertRaisesRegex(RuntimeError, 'Too many concurrent logins'):
            self.verify(baseline)

    def test_sqlite_connection_rejects_writes_without_new_sidecars(self):
        self.insert()
        before = self.fingerprint()
        with history._history_connection(self.path) as (connection, _):
            with self.assertRaises(sqlite3.OperationalError):
                connection.execute('DELETE FROM wtmp')
        self.assertEqual(self.fingerprint(), before)

    def test_wal_mode_fails_closed_before_a_readonly_connection_can_create_shared_memory(self):
        with sqlite3.connect(self.path) as connection:
            self.assertEqual(connection.execute('PRAGMA journal_mode=WAL').fetchone()[0], 'wal')
        before = self.fingerprint()
        with self.assertRaisesRegex(RuntimeError, 'rollback journal mode'):
            self.snapshot()
        self.assertEqual(self.fingerprint(), before)

    def test_invalid_inputs_cannot_expand_or_inject_the_history_query(self):
        baseline = self.snapshot()
        self.insert()
        for arguments in ({'user': "alice' OR 1=1 --"}, {'user': 'root'},
                          {'rhost': "127.0.0.1' OR 1=1"}, {'tty': 'pts/17 OR 1=1'},
                          {'tty': '/dev/tty0'}):
            with self.subTest(arguments=arguments), self.assertRaises(ValueError):
                self.verify(baseline, **arguments)
        for invalid in (None, history.LoginHistorySnapshot(-1, START),
                        history.LoginHistorySnapshot(0, 'not a time'),
                        history.LoginHistorySnapshot(True, START)):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                self.verify(invalid)

    def test_malformed_schema_is_an_error_not_an_empty_history(self):
        with sqlite3.connect(self.path) as connection:
            connection.execute('DROP TABLE wtmp')
            connection.execute('CREATE TABLE unrelated(ID INTEGER)')
        with self.assertRaises(sqlite3.OperationalError):
            self.snapshot()


class HistoryPrivilegeTests(unittest.TestCase):
    def test_unprivileged_history_inspection_fails_before_touching_database(self):
        with patch.object(os, 'geteuid', return_value=1000), patch.object(history, '_trusted_file') as inspect:
            with self.assertRaises(PermissionError):
                history.snapshot_login_history()
            with self.assertRaises(PermissionError):
                history.verify_login_history(history.LoginHistorySnapshot(0, START), user='alice')
            inspect.assert_not_called()


if __name__ == '__main__':
    unittest.main()
