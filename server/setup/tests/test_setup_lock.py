"""The setup lock must stay out of reach of every other local account."""
import fcntl
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / "src" / "hotstone-login"
sys.path.insert(0, str(SOURCE))

import setup_system


class SetupLockTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="hotstone-lock-")
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "setup.lock"
        for name, value in (("LOCK", self.path), ("_OWNER", os.geteuid())):
            replacement = patch.object(setup_system, name, value)
            replacement.start()
            self.addCleanup(replacement.stop)
        previous = os.umask(0o022)  # The installer runs with this mask.
        self.addCleanup(os.umask, previous)

    def mode(self):
        return stat.S_IMODE(self.path.stat().st_mode)

    def test_new_lock_cannot_be_opened_by_other_accounts(self):
        with setup_system.lock():
            self.assertEqual(self.mode(), 0o600)

    def test_world_readable_lock_of_an_earlier_preview_is_closed(self):
        self.path.touch()
        self.path.chmod(0o644)
        with setup_system.lock():
            self.assertEqual(self.mode(), 0o600)

    def test_second_setup_is_refused_until_the_first_one_ends(self):
        with setup_system.lock():
            with self.assertRaises(RuntimeError):
                setup_system.lock()
        with setup_system.lock() as stream:
            fcntl.flock(stream, fcntl.LOCK_UN)

    def test_untrusted_lock_files_are_refused(self):
        target = self.path.with_name("target")
        target.touch()
        self.path.symlink_to(target)
        with self.assertRaises(OSError):
            setup_system.lock()
        self.path.unlink()
        self.path.touch()
        self.path.chmod(0o666)
        with self.assertRaises(PermissionError):
            setup_system.lock()
        self.path.chmod(0o600)
        os.link(self.path, self.path.with_name("second-name"))
        with self.assertRaises(PermissionError):
            setup_system.lock()

    def test_foreign_owner_is_refused(self):
        self.path.touch()
        with patch.object(setup_system, "_OWNER", os.geteuid() + 1), self.assertRaises(PermissionError):
            setup_system.lock()


if __name__ == "__main__":
    unittest.main()
