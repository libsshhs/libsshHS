"""PTY login bookkeeping in private fixtures, plus a native ABI comparison."""
from contextlib import contextmanager
import ctypes as C
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / "src" / "hotstone-login"
sys.path.insert(0, str(SOURCE))
import pam_session as pam


class AccountingTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="hotstone-accounting-test-")
        self.addCleanup(self.directory.cleanup)
        self.paths = [Path(self.directory.name) / "utmp"]
        self.legacy_history = Path(self.directory.name) / "wtmp"
        self.legacy_history.write_bytes(b"Existing history must not be changed by HotStone")
        for path in self.paths:
            path.write_bytes(b"")
        self.master, self.slave = os.openpty()
        self.addCleanup(os.close, self.master)
        self.addCleanup(os.close, self.slave)
        self.tty = os.ttyname(self.slave)
        for target, attribute, replacement in (
                (pam, "_require_root", lambda: None),
                (pam, "_accounting_files", self.private_files)):
            context = patch.object(target, attribute, replacement)
            context.start()
            self.addCleanup(context.stop)

    @contextmanager
    def private_files(self, paths):
        # Deliberately bypass only root-owned global database selection. Actual
        # record construction, fixed offsets and file writes still execute.
        self.assertEqual(list(paths), self.paths)
        descriptors = [os.open(path, os.O_RDWR | os.O_CLOEXEC) for path in paths]
        try:
            yield descriptors
        finally:
            for fd in descriptors:
                os.close(fd)

    def record(self, **kwargs):
        return pam.LoginAccounting("alice", self.tty, os.getpid(), "192.0.2.7", _paths=self.paths, **kwargs)

    @staticmethod
    def records(path):
        raw = path.read_bytes()
        size = C.sizeof(pam.UtmpRecord)
        return [pam.UtmpRecord.from_buffer_copy(raw[i:i + size]) for i in range(0, len(raw), size)]

    def test_login_and_logout_update_utmp_without_legacy_history_writes(self):
        transaction = self.record()
        history_before = self.legacy_history.read_bytes()
        with transaction:
            current, = self.records(self.paths[0])
            self.assertEqual(current.ut_type, 7)
            self.assertEqual(current.ut_pid, os.getpid())
            self.assertEqual(current.ut_user, b"alice")
            self.assertEqual(current.ut_line, self.tty.removeprefix("/dev/").encode())
            self.assertEqual(current.ut_host, b"192.0.2.7")
        current, = self.records(self.paths[0])
        self.assertEqual(current.ut_type, 8)
        self.assertEqual(current.ut_user, b"")
        self.assertEqual(current.ut_host, b"")
        self.assertEqual(self.legacy_history.read_bytes(), history_before)
        before = self.paths[0].read_bytes()
        transaction.close()
        self.assertEqual(self.paths[0].read_bytes(), before)
        self.assertEqual(self.legacy_history.read_bytes(), history_before)

    def test_a_reused_pty_record_is_not_cleared_by_previous_session(self):
        transaction = self.record().open()
        newer = self.records(self.paths[0])[0]
        newer.ut_pid += 1
        newer.ut_user = b"bob"
        self.paths[0].write_bytes(bytes(newer))
        transaction.close()
        self.assertEqual(self.paths[0].read_bytes(), bytes(newer))

    def test_partial_utmp_failure_restores_the_original_current_sessions(self):
        unrelated = pam.UtmpRecord()
        unrelated.ut_type, unrelated.ut_pid = 7, 12345
        unrelated.ut_line, unrelated.ut_id, unrelated.ut_user = b"pts/99999", b"old!", b"bob"
        self.paths[0].write_bytes(bytes(unrelated))
        before = self.paths[0].read_bytes()
        original = pam._write_at
        calls = []

        def partial_failure(fd, block, offset):
            calls.append(fd)
            if len(calls) == 1:
                os.pwrite(fd, bytes(block)[:10], offset)
                raise OSError("simulated full utmp filesystem")
            original(fd, block, offset)

        with patch.object(pam, "_write_at", partial_failure):
            with self.assertRaises(OSError):
                self.record().open()
        self.assertEqual(self.paths[0].read_bytes(), before)

    def test_id_collision_does_not_replace_another_login(self):
        other = pam.UtmpRecord()
        other.ut_type, other.ut_pid = 7, 12345
        other.ut_line, other.ut_user = b"pts/99999", b"bob"
        number = int(self.tty.rsplit("/", 1)[1])
        other.ut_id = b"h" + number.to_bytes(3, "big")
        self.paths[0].write_bytes(bytes(other))
        with self.record():
            rows = self.records(self.paths[0])
            self.assertEqual(len(rows), 2)
            self.assertEqual(bytes(rows[0]), bytes(other))
            self.assertNotEqual(pam._record_id(rows[0]), pam._record_id(rows[1]))
        self.assertEqual(bytes(self.records(self.paths[0])[0]), bytes(other))

    def test_malformed_databases_are_refused_before_any_changes(self):
        self.paths[0].write_bytes(b"not a complete utmp record")
        before = self.paths[0].read_bytes()
        with self.assertRaises(ValueError):
            self.record().open()
        self.assertEqual(self.paths[0].read_bytes(), before)

    def test_legacy_history_path_cannot_be_reintroduced(self):
        with self.assertRaises(ValueError):
            pam.LoginAccounting("alice", self.tty, os.getpid(), "192.0.2.7",
                                _paths=[self.paths[0], self.legacy_history])

    def test_pipe_only_sessions_cannot_invent_a_tty_record(self):
        with self.assertRaises(ValueError):
            pam.LoginAccounting("alice", None, os.getpid(), "192.0.2.7")

    def test_normal_file_cannot_be_recorded_as_a_tty(self):
        with patch.object(pam.os, "stat", return_value=SimpleNamespace(st_mode=stat.S_IFREG | 0o600)):
            with self.assertRaises(PermissionError):
                self.record().open()
        self.assertEqual(self.paths[0].read_bytes(), b"")

    def test_second_open_is_refused(self):
        transaction = self.record().open()
        with self.assertRaises(RuntimeError):
            transaction.open()
        transaction.close()
        with self.assertRaises(RuntimeError):
            transaction.open()

    def test_ipv6_is_stored_in_network_order(self):
        record = pam.LoginAccounting("alice", self.tty, os.getpid(), "2001:db8::4", _paths=self.paths)
        with record:
            raw = self.paths[0].read_bytes()
            position = pam.UtmpRecord.ut_addr_v6.offset
            self.assertEqual(raw[position:position + 16], bytes.fromhex("20010db8000000000000000000000004"))


class AccountingAbiAndTrustTests(unittest.TestCase):
    def test_database_metadata_rejects_non_root_symlinks_hardlinks_and_unsafe_write(self):
        base = dict(st_uid=0, st_gid=0, st_nlink=1, st_mode=stat.S_IFREG | 0o664)
        pam._trusted_database(SimpleNamespace(**base))
        for changes in ({"st_uid": 1000}, {"st_nlink": 2}, {"st_mode": stat.S_IFLNK | 0o777},
                        {"st_mode": stat.S_IFREG | 0o666}, {"st_gid": 123456}):
            with self.subTest(changes=changes), self.assertRaises(PermissionError):
                pam._trusted_database(SimpleNamespace(**(base | changes)))

    def test_unsupported_abi_is_rejected(self):
        with patch.object(pam.platform, "machine", return_value="aarch64"):
            with self.assertRaises(RuntimeError):
                pam._accounting_abi()

    @unittest.skipUnless(shutil.which("cc"), "C compiler required for independent native ABI comparison")
    def test_ctypes_record_matches_actual_glibc_utmpx_header(self):
        source = r'''
            #define _GNU_SOURCE
            #include <stddef.h>
            #include <stdio.h>
            #include <utmp.h>
            #include <utmpx.h>
            int main(void) {
                printf("%zu %zu %zu %zu %zu %zu %zu %zu %zu\n", sizeof(struct utmpx),
                  offsetof(struct utmpx, ut_pid), offsetof(struct utmpx, ut_line),
                  offsetof(struct utmpx, ut_id), offsetof(struct utmpx, ut_user),
                  offsetof(struct utmpx, ut_host), offsetof(struct utmpx, ut_session),
                  offsetof(struct utmpx, ut_tv), offsetof(struct utmpx, ut_addr_v6));
                return sizeof(struct utmp) == sizeof(struct utmpx) ? 0 : 1;
            }
        '''
        with tempfile.TemporaryDirectory(prefix="hotstone-utmp-abi-") as temp:
            path = Path(temp)
            (path / "abi.c").write_text(source)
            subprocess.run([shutil.which("cc"), "-Wall", "-Wextra", "-Werror", str(path / "abi.c"),
                            "-o", str(path / "abi")], check=True, capture_output=True, timeout=15)
            measured = subprocess.run([str(path / "abi")], check=True, capture_output=True,
                                      text=True, timeout=3).stdout.split()
        fields = ("ut_pid", "ut_line", "ut_id", "ut_user", "ut_host", "ut_session", "ut_tv", "ut_addr_v6")
        expected = [C.sizeof(pam.UtmpRecord)] + [getattr(pam.UtmpRecord, key).offset for key in fields]
        self.assertEqual([int(item) for item in measured], expected)


if __name__ == "__main__":
    unittest.main()
