"""Verify that the exec-only test server checks process rights before opening configuration."""

import ctypes
import os
import runpy
import subprocess
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import Mock, patch

DRIVER = Path(__file__).resolve().parents[1] / "Server Bibliothek/beispiel/hotstone-testserver.py"
SERVER = runpy.run_path(str(DRIVER))
REQUIRE = SERVER["require_unprivileged_listener"]


class Startup(unittest.TestCase):
    def test_denial_precedes_files_library_and_listener(self):
        entry = SERVER["main"]
        with (patch.object(sys, "argv", [str(DRIVER), "--public-key", "unused"]),
              patch.dict(entry.__globals__, require_unprivileged_listener=Mock(side_effect=PermissionError("denied"))),
              patch.object(Path, "open", side_effect=AssertionError("opened a file")),
              self.assertRaisesRegex(PermissionError, "denied")):
            entry()


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux process credentials")
class Linux(unittest.TestCase):
    def test_saved_root_and_supplementary_root_group(self):
        for uids, gids, groups in [((1000, 1000, 0), (1000,) * 3, []),
                                   ((1000,) * 3, (1000, 1000, 0), []),
                                   ((1000,) * 3, (1000,) * 3, [0])]:
            with self.subTest(uids=uids, gids=gids, groups=groups), \
                    patch.object(os, "getresuid", return_value=uids), \
                    patch.object(os, "getresgid", return_value=gids), \
                    patch.object(os, "getgroups", return_value=groups), self.assertRaises(PermissionError):
                REQUIRE()

    def test_capability_sets_and_missing_information(self):
        caps = dict.fromkeys(("CapEff", "CapPrm", "CapInh", "CapAmb"), 0)
        with patch.object(os, "getresuid", return_value=(1000,) * 3), \
                patch.object(os, "getresgid", return_value=(1000,) * 3), \
                patch.object(os, "getgroups", return_value=[]):
            for name in caps:
                status = "\n".join(f"{key}: {value:x}" for key, value in (caps | {name: 1}).items())
                with self.subTest(name=name), patch.object(Path, "read_text", return_value=status), \
                        self.assertRaises(PermissionError):
                    REQUIRE()
            with patch.object(Path, "read_text", return_value=""), self.assertRaises(RuntimeError):
                REQUIRE()

    def test_real_process(self):
        if os.geteuid() == 0:
            child = subprocess.run([sys.executable, "-B", DRIVER, "--public-key", "/nonexistent/test.pub"],
                                   capture_output=True, timeout=5, text=True, check=False)
            self.assertNotEqual(child.returncode, 0)
            self.assertEqual(child.stdout, "")
            self.assertEqual(child.stderr.strip(), "Start the test server as an unprivileged user")
        else:
            REQUIRE()
            with ThreadPoolExecutor(max_workers=1) as pool:
                status = pool.submit(Path("/proc/thread-self/status").read_text).result()
            self.assertRegex(status, r"(?m)^NoNewPrivs:\s+1$")


@unittest.skipUnless(os.name == "nt", "Windows process token")
class Windows(unittest.TestCase):
    def test_token_elevation_and_query_failure(self):
        from ctypes import wintypes as W

        for elevation, size, error in [(0, 4, None), (1, 4, PermissionError),
                                       (0, 0, RuntimeError), (0, None, OSError)]:
            def info(token, kind, value, capacity, written, size=size, elevation=elevation):
                self.assertEqual((kind, capacity), (20, ctypes.sizeof(W.DWORD)))
                if size is None:
                    ctypes.set_last_error(5)
                    return False
                ctypes.cast(value, ctypes.POINTER(W.DWORD))[0] = elevation
                ctypes.cast(written, ctypes.POINTER(W.DWORD))[0] = size
                return True

            with self.subTest(elevation=elevation, size=size), \
                    patch.dict(REQUIRE.__globals__, windows_process_token=lambda: nullcontext((None, info))), \
                    self.assertRaises(error) if error else nullcontext():
                REQUIRE()


if __name__ == "__main__":
    unittest.main()
