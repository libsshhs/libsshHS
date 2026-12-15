"""Exercise the installer command runner with short, real child processes."""

import hashlib
import errno
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

SOURCE = Path(__file__).resolve().parents[1] / "src" / "hotstone-login"
sys.path.insert(0, str(SOURCE))

import setup_runtime


class FakeUI:
    def __init__(self, actions=()):
        self.actions = list(actions)
        self.views = []

    def poll_action(self):
        return self.actions.pop(0) if self.actions else None

    def log_view(self, text, title=None):
        self.views.append((text, title))


class RuntimeTests(unittest.TestCase):
    def setUp(self):
        self.old = setup_runtime.active()
        self.directory = tempfile.TemporaryDirectory(prefix="hotstone-runtime-")
        self.addCleanup(self.directory.cleanup)
        self.log = Path(self.directory.name) / "run.log"
        self.execution = setup_runtime.Execution(log_path=self.log)
        setup_runtime.set_execution(self.execution)

    def tearDown(self):
        self.execution.close()
        setup_runtime.set_execution(self.old)

    def command(self, source, **kwargs):
        return setup_runtime.run([sys.executable, "-c", source], **kwargs)

    def test_returncode_stdout_stderr_and_unicode(self):
        p = self.command("import sys; print('Grüße'); print('diagnostic', file=sys.stderr)",
                         text=True, capture_output=True, check=True, timeout=3)
        self.assertEqual(p.returncode, 0)
        self.assertEqual(p.stdout, "Grüße\n")
        self.assertEqual(p.stderr, "diagnostic\n")
        log = self.execution.text()
        self.assertIn("Grüße", log)
        self.assertIn("diagnostic", log)
        self.assertIn("[exit 0]", log)
        self.assertEqual(stat.S_IMODE(self.log.stat().st_mode), 0o600)

    def test_binary_output_is_returned_without_text_conversion(self):
        p = self.command("import sys; sys.stdout.buffer.write(bytes([0,255,1]))", capture_output=True)
        self.assertEqual(p.stdout, b"\x00\xff\x01")
        self.assertIn("[NUL]", self.execution.text())

    def test_secret_stdin_is_passed_without_becoming_a_log_entry(self):
        secret = b"private-password-never-log-8f096264\n"
        p = self.command("import sys, hashlib; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())",
                         input=secret, text=True, capture_output=True, check=True, timeout=3)
        self.assertEqual(p.stdout.strip(), hashlib.sha256(secret).hexdigest())
        self.assertNotIn(secret.strip().decode(), self.execution.text())
        self.assertNotIn(secret.strip(), self.log.read_bytes())

    def test_text_stdin_and_early_closed_stdin(self):
        p = self.command("import sys; print(len(sys.stdin.read()))", input="äbc\n", text=True, timeout=3)
        self.assertEqual(p.stdout, "4\n")
        p = self.command("import sys; sys.stdin.close()", input=b"x" * 50000, timeout=3)
        self.assertEqual(p.returncode, 0)

    def test_failed_command_preserves_exit_code_and_diagnostics(self):
        with self.assertRaises(subprocess.CalledProcessError) as raised:
            self.command("import sys; print('error detail', file=sys.stderr); sys.exit(7)",
                         text=True, capture_output=True, check=True, timeout=3)
        self.assertEqual(raised.exception.returncode, 7)
        self.assertEqual(raised.exception.stderr, "error detail\n")
        self.assertIn("[exit 7]", self.execution.text())

    def test_timeout_preserves_partial_output_and_reaps_child(self):
        started = time.monotonic()
        with self.assertRaises(subprocess.TimeoutExpired) as raised:
            self.command("import time; print('started', flush=True); time.sleep(8)",
                         text=True, timeout=0.15)
        self.assertLess(time.monotonic() - started, 2)
        self.assertIn("started", raised.exception.output)
        self.assertIn("[exit -9]", self.execution.text())

    def test_timeout_covers_blocked_stdin_writer(self):
        # A child which delays reading stdin must not postpone the timer or
        # freeze the UI while the parent's write fills the pipe buffer.
        started = time.monotonic()
        with self.assertRaises(subprocess.TimeoutExpired):
            self.command("import sys,time; time.sleep(.5); sys.stdin.buffer.read()",
                         input=b"x" * (1024 * 1024), timeout=0.1)
        self.assertLess(time.monotonic() - started, 0.4)

    def test_cancellable_probe_stops_promptly(self):
        self.execution.ui = FakeUI(["cancel"])
        started = time.monotonic()
        with self.assertRaises(setup_runtime.Cancelled):
            self.command("import time; time.sleep(8)", cancellable=True, timeout=3)
        self.assertLess(time.monotonic() - started, 2)
        self.assertTrue(self.execution.cancel_pending)

    def test_mutation_completes_before_cancel_is_delivered(self):
        completed = Path(self.directory.name) / "complete"
        self.execution.ui = FakeUI(["cancel"])
        with self.assertRaises(setup_runtime.Cancelled):
            self.command("import pathlib,sys,time; time.sleep(.15); pathlib.Path(sys.argv[1]).write_text('complete')"
                         .replace("sys.argv[1]", repr(str(completed))),
                         cancellable=False, timeout=3)
        self.assertEqual(completed.read_text(), "complete")
        self.assertIn("[exit 0]", self.execution.text())

    def test_help_shows_details_and_does_not_cancel(self):
        self.execution.ui = FakeUI(["help"])
        p = self.command("import time; print('work in progress', flush=True); time.sleep(.1)", timeout=3)
        self.assertEqual(p.returncode, 0)
        self.assertEqual(len(self.execution.ui.views), 1)
        self.assertIn("HotStone installer", self.execution.ui.views[0][0])
        self.assertFalse(self.execution.cancel_pending)

    def test_recovery_is_not_cancelled_and_preserves_pending_request(self):
        self.execution.cancel_pending = True
        self.execution.ui = FakeUI(["cancel"])
        with self.execution.recovery():
            p = self.command("print('rollback completed')", check=True, cancellable=True, timeout=3)
            self.assertEqual(p.returncode, 0)
            self.execution.checkpoint()
        with self.assertRaises(setup_runtime.Cancelled):
            self.execution.checkpoint()
        self.assertFalse(self.execution.recovering)

    def test_stdout_stderr_are_drained_concurrently(self):
        p = self.command("import sys; sys.stdout.buffer.write(b'o'*140000); sys.stderr.buffer.write(b'e'*140000)",
                         capture_output=True, timeout=3)
        self.assertEqual(p.stdout, b"o" * 140000)
        self.assertEqual(p.stderr, b"e" * 140000)

    def test_terminal_escape_is_not_stored_as_active_control_sequence(self):
        p = self.command("import sys; sys.stdout.write(chr(27)+'[2Jmalicious')", capture_output=True, timeout=3)
        self.assertIn(b"\x1b[2J", p.stdout)
        self.assertNotIn("\x1b", self.execution.text())
        self.assertIn("[ESC][2J", self.execution.text())

    def test_existing_log_or_symlink_is_never_overwritten(self):
        old = self.log.read_bytes()
        with self.assertRaises(FileExistsError):
            setup_runtime.Execution(log_path=self.log)
        link = self.log.parent / "symlink.log"
        link.symlink_to(self.log)
        with self.assertRaises(FileExistsError):
            setup_runtime.Execution(log_path=link)
        self.assertEqual(self.log.read_bytes(), old)

    def test_no_execution_context_delegates_to_subprocess(self):
        setup_runtime.set_execution(None)
        p = self.command("print('plain subprocess')", text=True, capture_output=True, timeout=3)
        self.assertEqual(p.stdout, "plain subprocess\n")
        self.assertNotIn("plain subprocess", self.execution.text())

    def test_lost_terminal_does_not_kill_a_running_mutation(self):
        self.execution.ui = Mock()
        self.execution.ui.poll_action.side_effect = OSError(errno.EIO, 'terminal disconnected')
        done = Path(self.directory.name) / 'finished'
        result = self.command('import pathlib,time; time.sleep(.1); pathlib.Path(' + repr(str(done)) + ').write_text("done")',
                              check=True, timeout=3)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(done.read_text(), 'done')
        self.assertTrue(self.execution.terminal_lost)
        self.assertIsNone(self.execution.ui)

    def test_failed_log_destination_does_not_stop_pipe_drain_or_completion(self):
        self.execution._stream.close()
        broken = Mock()
        broken.write.side_effect = OSError(errno.ENOSPC, 'diagnostic disk full')
        broken.close.side_effect = OSError(errno.EIO, 'flush failed')
        self.execution._stream = broken
        result = self.command("import sys; sys.stdout.buffer.write(b'x'*160000); sys.stderr.buffer.write(b'y'*160000)",
                              check=True, timeout=3)
        self.assertEqual(len(result.stdout), 160000)
        self.assertEqual(len(result.stderr), 160000)
        self.assertIsNotNone(self.execution.log_error)
        self.assertIsNone(self.execution._stream)

    def test_recovery_runs_even_when_first_diagnostic_raises_eio(self):
        import installer
        with patch.object(installer, 'phase', side_effect=OSError(errno.EIO, 'lost terminal')), \
                patch.object(installer, '_recover') as restore:
            installer.recover()
        restore.assert_called_once()
        self.assertTrue(self.execution.terminal_lost)

    def test_recovery_filesystem_failure_remains_fatal(self):
        import installer
        with patch.object(installer, 'phase'), \
                patch.object(installer, '_recover', side_effect=OSError(errno.ENOSPC, 'cannot restore config')):
            with self.assertRaisesRegex(OSError, 'cannot restore config'):
                installer.recover()


if __name__ == "__main__":
    unittest.main()
