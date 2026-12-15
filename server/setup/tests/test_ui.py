"""Real PTY checks for terminal navigation, secret handling and resize safety.

No package manager, user database, SSH daemon or system configuration is touched.
The child processes only talk to a fresh pseudo-terminal owned by the test.
Run with: python3 -m unittest discover -s tests -p test_ui.py -v
"""

from io import StringIO
import fcntl
import json
import os
from pathlib import Path
import pty
import re
import select
import struct
import subprocess
import sys
import termios
import time
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / "src" / "hotstone-login"
sys.path.insert(0, str(SOURCE))

import setup_i18n
from setup_ui import Console, Navigation, cell_width, clip_cells, safe_text, wrap_cells, syntax_fragments


class DisconnectedTerminalTests(unittest.TestCase):
    def test_close_clears_state_even_when_terminal_driver_fails(self):
        ui = Console.__new__(Console)
        ui._raw, ui._screen, ui._closed = True, True, False
        ui._attrs, ui._fd = ['fixture'], 99999
        ui._write = lambda *a: None
        with patch('setup_ui.termios.tcsetattr', side_effect=termios.error(5, 'terminal gone')):
            ui.close()
            ui.close()
        self.assertTrue(ui._closed)
        self.assertFalse(ui._raw)
        self.assertIsNone(ui._attrs)

    def test_failed_reset_output_still_attempts_terminal_restore(self):
        ui = Console.__new__(Console)
        ui._raw, ui._screen, ui._closed = True, True, False
        ui._attrs, ui._fd = ['fixture'], 99999
        def disconnected(*args):
            raise OSError(5, 'terminal gone')
        ui._write = disconnected
        with patch('setup_ui.termios.tcsetattr') as restore:
            ui.close()
        restore.assert_called_once_with(99999, termios.TCSANOW, ['fixture'])
        self.assertTrue(ui._closed)
        self.assertFalse(ui._raw)


class Terminal:
    def __init__(self, body, width=80, height=24, language="en", plain=False, env=None):
        self.master, self.slave = pty.openpty()
        self.observed_read, observed_write = os.pipe()
        self.input_consumed = 0
        self.observation_buffer = bytearray()
        self.resize(width, height)
        self.before = termios.tcgetattr(self.slave)
        source = (
            "import json, os, select, sys, termios, time\n"
            "import setup_ui\n"
            "original_read = os.read\n"
            "def observed_read(fd, amount):\n"
            "    data = original_read(fd, amount)\n"
            "    if fd == 0 and data:\n"
            f"        os.write({observed_write}, (str(len(data)) + '\\n').encode())\n"
            "    return data\n"
            "setup_ui.os.read = observed_read\n"
            "from setup_ui import Console, Navigation\n"
            "original = termios.tcgetattr(0)\n"
            f"c = Console(language={language!r}, plain={plain!r})\n"
            "result = {}\n"
            "try:\n"
            + "\n".join("    " + line for line in body.splitlines()) + "\n"
            "except Navigation as exc:\n"
            "    result = {'navigation': exc.action}\n"
            "except BaseException as exc:\n"
            "    result = {'exception': type(exc).__name__ + ': ' + str(exc)}\n"
            "finally:\n"
            "    c.close()\n"
            "result['terminal_restored'] = original == termios.tcgetattr(0)\n"
            "print('\\nRESULT:' + json.dumps(result, ensure_ascii=False), flush=True)\n"
        )
        environment = dict(os.environ, PYTHONPATH=str(SOURCE), TERM="xterm-256color", PYTHONUNBUFFERED="1")
        environment.pop("NO_COLOR", None)
        environment.pop("COLORTERM", None)
        if env:
            environment.update(env)
        self.process = subprocess.Popen([sys.executable, "-c", source], stdin=self.slave, stdout=self.slave,
                                        stderr=self.slave, env=environment, start_new_session=True,
                                        pass_fds=(observed_write,))
        os.close(observed_write)
        self.output = bytearray()

    def resize(self, width, height):
        fcntl.ioctl(self.slave, termios.TIOCSWINSZ, struct.pack("HHHH", height, width, 0, 0))

    def read(self, timeout=0.1):
        if select.select([self.master], [], [], timeout)[0]:
            try:
                data = os.read(self.master, 65536)
            except OSError:
                data = b""
            self.output.extend(data)
            return data
        return b""

    def wait_for(self, needle, timeout=15, after=0):
        if isinstance(needle, str):
            needle = needle.encode("utf-8")
        deadline = time.monotonic() + timeout
        while needle not in self.output[after:]:
            self.read(0.03)
            if time.monotonic() > deadline or self.process.poll() is not None:
                # Process exit is not terminal EOF: the PTY may still hold
                # several complete redraw frames and the final result marker.
                while self.read(0):
                    pass
                if needle not in self.output[after:]:
                    raise AssertionError(f"Terminal did not emit {needle!r}: {bytes(self.output[-2500:])!r}")
        return len(self.output)

    def send(self, value):
        data = value.encode("utf-8") if isinstance(value, str) else value
        while data:
            written = os.write(self.master, data)
            data = data[written:]

    def wait_input(self, count, timeout=15):
        """Wait for the child to read input bytes, without recording their value."""
        deadline = time.monotonic() + timeout
        while self.input_consumed < count:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or self.process.poll() is not None:
                raise AssertionError(f"Child read {self.input_consumed} of {count} input bytes")
            if select.select([self.observed_read], [], [], min(remaining, 0.1))[0]:
                chunk = os.read(self.observed_read, 4096)
                if not chunk:
                    raise AssertionError("Child closed input observation pipe")
                self.observation_buffer.extend(chunk)
                while b"\n" in self.observation_buffer:
                    line, _, tail = self.observation_buffer.partition(b"\n")
                    self.observation_buffer[:] = tail
                    self.input_consumed += int(line)
            self.read(0)

    def result(self, timeout=15):
        self.wait_for(b"RESULT:", timeout=timeout)
        self.process.wait(timeout=timeout)
        while self.read(0):
            pass
        match = re.search(rb"RESULT:([^\r\n]+)", self.output)
        if not match:
            raise AssertionError("Child produced no result")
        result = json.loads(match.group(1).decode("utf-8"))
        if "exception" in result:
            raise AssertionError(result["exception"])
        if not result["terminal_restored"] or termios.tcgetattr(self.slave) != self.before:
            raise AssertionError("Terminal attributes were not restored")
        return result

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=1)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=1)
        os.close(self.master)
        os.close(self.slave)
        os.close(self.observed_read)


class TranslationTests(unittest.TestCase):
    def tearDown(self):
        setup_i18n.set_language("en")

    def test_import_default_has_no_locale_dependency(self):
        result = subprocess.run([sys.executable, "-c", "import setup_i18n; print(setup_i18n.get_language())"],
                                env=dict(os.environ, PYTHONPATH=str(SOURCE), LANG="de_DE.UTF-8"),
                                capture_output=True, text=True, check=True)
        self.assertEqual(result.stdout, "en\n")
        self.assertEqual(result.stderr, "")

    def test_language_switch_and_rejected_value(self):
        setup_i18n.set_language("de")
        self.assertEqual(setup_i18n.tr("Deutsch", "English"), "Deutsch")
        with self.assertRaises(ValueError):
            setup_i18n.set_language("windows")
        self.assertEqual(setup_i18n.get_language(), "de")
        setup_i18n.set_language("en")
        self.assertEqual(setup_i18n.tr("Deutsch", "English"), "English")


class PlainTests(unittest.TestCase):
    def make_console(self, text, **kwargs):
        output = StringIO()
        c = Console(input_stream=StringIO(text), output_stream=output, **kwargs)
        c.page(3, "Local computer", ["Select the operating system explicitly."])
        self.addCleanup(c.close)
        return c, output

    def test_choice_without_default_requires_explicit_answer(self):
        c, out = self.make_console("\n9\n2\n")
        self.assertEqual(c.choose([("1", "Windows"), ("2", "Linux")]), "2")
        self.assertEqual(out.getvalue().count("Please choose: 1, 2"), 2)
        self.assertNotIn("Choice [1]", out.getvalue())
        self.assertNotIn("\x1b", out.getvalue())

    def test_pipe_secret_never_written(self):
        c, out = self.make_console("Secret-do-not-log-Äß\n")
        self.assertEqual(c.ask("Password", secret=True), "Secret-do-not-log-Äß")
        self.assertNotIn("Secret-do-not-log", out.getvalue())

    def test_pipe_navigation_and_eof(self):
        for value, action in [("\x1bOP\n", "restart"), ("\x1b[12~\n", "back"), ("\x1b\n", "cancel"),
                              ("\x03\n", "cancel"), ("", "cancel")]:
            with self.subTest(action=action, value=value):
                c, _ = self.make_console(value)
                with self.assertRaises(Navigation) as raised:
                    c.ask("Input")
                self.assertEqual(raised.exception.action, action)

    def test_pipe_disabled_back_and_restart_preserve_prompt(self):
        c, out = self.make_console("\x1bOP\n\x1bOQ\naccepted\n")
        self.assertEqual(c.ask("Input", allow_back=False, allow_restart=False), "accepted")
        self.assertNotIn("F1 Restart", out.getvalue())
        self.assertNotIn("F2 Back", out.getvalue())

    def test_length_limit_drains_complete_line(self):
        c, out = self.make_console("1234567890123456789\nvalid\n")
        self.assertEqual(c.ask("Input", max_length=5), "valid")
        self.assertEqual(out.getvalue().count("The input is too long."), 1)

    def test_pipe_control_character_cannot_reach_answer(self):
        c, out = self.make_console("bad\x1b[2J\nvalid\n")
        self.assertEqual(c.ask("Input"), "valid")
        self.assertIn("invalid control characters", out.getvalue())

    def test_yes_uses_intended_default(self):
        c, _ = self.make_console("\n1\n")
        self.assertFalse(c.yes("Continue?"))
        self.assertTrue(c.yes("Continue?"))

    def test_choices_reject_empty_and_duplicate_definitions(self):
        c, _ = self.make_console("")
        for options in [[], [("1", "A"), ("1", "B")]]:
            with self.assertRaises(ValueError):
                c.choose(options)
        with self.assertRaises(ValueError):
            c.choose([("1", "A")], default="2")

    def test_display_sanitizes_osc_csi_and_control_characters(self):
        self.assertEqual(safe_text("a\x1b[2Jb\x1b]0;Injected title\x07c\x08d"), "abcd")
        self.assertEqual(cell_width("Häuser界e\u0301"), 9)
        self.assertEqual(clip_cells("界a", 1), "")
        self.assertEqual(wrap_cells("界a", 1), ["…", "a"])

    def test_shell_syntax_semantics_preserve_original_command(self):
        text = 'ssh-keygen -f "$HOME/.ssh/hotstone" -C \'literal $HOME\' # local only'
        parts = syntax_fragments(text)
        self.assertEqual("".join(value for _, value in parts), text)
        self.assertIn(("syntax_command", "ssh-keygen"), parts)
        self.assertIn(("syntax_variable", "$HOME"), parts)
        self.assertIn(("syntax_string", "'literal $HOME'"), parts)
        self.assertIn(("syntax_comment", "# local only"), parts)

    def test_powershell_syntax_and_escaped_dollar(self):
        text = 'if (Test-Path $env:USERPROFILE) { Write-Host "`$literal $actual" }'
        parts = syntax_fragments(text)
        self.assertEqual("".join(value for _, value in parts), text)
        self.assertIn(("syntax_keyword", "if"), parts)
        self.assertIn(("syntax_command", "Test-Path"), parts)
        self.assertIn(("syntax_variable", "$env:USERPROFILE"), parts)
        self.assertIn(("syntax_variable", "$actual"), parts)
        self.assertNotIn(("syntax_variable", "$literal"), parts)

    def test_plain_command_details_are_exact_text_without_highlighting(self):
        c, out = self.make_console("", plain=True)
        command = 'ssh-keygen -f "$HOME/.ssh/key" # comment'
        c.log_view(command, syntax=True)
        self.assertIn(command, out.getvalue())
        self.assertNotIn("\x1b", out.getvalue())


class FragmentedDecoderTests(unittest.TestCase):
    """Virtual time separates VT escape timing from the CI scheduler."""

    def setUp(self):
        self.console = Console(input_stream=StringIO(), output_stream=StringIO())
        self.addCleanup(self.console.close)
        self.clock = patch('setup_ui.time.monotonic', return_value=100.0)
        self.now = self.clock.start()
        self.addCleanup(self.clock.stop)

    def test_fragmented_function_key_waits_for_complete_sequence(self):
        for fragment, at, expected in [(b"\x1b", 100.0, (None, "")),
                                        (b"[", 100.015, (None, "")),
                                        (b"11~", 100.030, ("f1", ""))]:
            self.now.return_value = at
            self.console._buffer.extend(fragment)
            self.assertEqual(self.console._read_event(timeout=0), expected)
        self.assertEqual(self.console._buffer, bytearray())

    def test_lone_escape_expires_only_at_decoder_deadline(self):
        self.console._buffer.extend(b"\x1b")
        self.assertEqual(self.console._read_event(timeout=0), (None, ""))
        self.now.return_value = 100.074
        self.assertEqual(self.console._read_event(timeout=0), (None, ""))
        self.now.return_value = 100.076
        self.assertEqual(self.console._read_event(timeout=0), ("escape", ""))

    def test_split_unicode_never_emits_incomplete_codepoint(self):
        self.console._buffer.extend(b"\xc3")
        self.assertEqual(self.console._read_event(timeout=0), (None, ""))
        self.console._buffer.extend(b"\xbc")
        self.assertEqual(self.console._read_event(timeout=0), ("text", "ü"))


@unittest.skipUnless(os.name == "posix", "termios/PTYS require POSIX")
class PtyTests(unittest.TestCase):
    ASK = "c.page(2, 'Account', ['The settings can be changed later.'])\nresult['answer'] = c.ask('Input', help_text='Specific setup help')"

    def test_f1_f2_escape_ctrl_c_restore_terminal(self):
        for key, action in [(b"\x1bOP", "restart"), (b"\x1b[11~", "restart"),
                            (b"\x1bOQ", "back"), (b"\x1b[12~", "back"),
                            (b"\x1b", "cancel"), (b"\x03", "cancel")]:
            with self.subTest(key=key), Terminal(self.ASK) as tty:
                tty.wait_for("Input: ")
                tty.send(key)
                self.assertEqual(tty.result()["navigation"], action)

    def test_disabled_f1_f2_do_not_discard_input(self):
        body = "c.page(1, 'Language', [])\nresult['answer'] = c.ask('Input', allow_back=False, allow_restart=False)"
        with Terminal(body) as tty:
            tty.wait_for("Input: ")
            tty.send(b"part\x1bOP\x1bOQial\r")
            self.assertEqual(tty.result()["answer"], "partial")

    def test_utf8_split_byte_input_editing(self):
        with Terminal(self.ASK) as tty:
            tty.wait_for("Input: ")
            tty.send(b"Gr\xc3")
            tty.wait_input(3)
            tty.send(b"\xbc\xc3\x9fe")
            tty.send(b"\x1b[D!\x1b[F\r")
            self.assertEqual(tty.result()["answer"], "Grüß!e")

    def test_combining_character_backspace(self):
        with Terminal(self.ASK) as tty:
            tty.wait_for("Input: ")
            tty.send("Cafe\u0301\x7fX\r")
            self.assertEqual(tty.result()["answer"], "CafX")

    def test_secret_does_not_echo_on_color_or_plain_tty(self):
        secret = "VeryPrivate-AE-ß-phrase"
        body = "c.page(2, 'Password', [])\nresult['correct'] = c.ask('Secret', secret=True) == 'VeryPrivate-AE-ß-phrase'"
        for plain in (False, True):
            with self.subTest(plain=plain), Terminal(body, plain=plain) as tty:
                tty.wait_for("Secret: ")
                tty.send(secret + "\r")
                self.assertTrue(tty.result()["correct"])
                self.assertNotIn(secret.encode(), tty.output)
                self.assertNotIn(b"VeryPrivate", tty.output)
                self.assertIn(b"****", tty.output)

    def test_f3_help_preserves_partially_typed_answer(self):
        with Terminal(self.ASK) as tty:
            tty.wait_for("Input: ")
            tty.send(b"half\x1bOR")
            tty.wait_for("Specific setup help")
            tty.send(b"\x1bOR-finished\r")
            self.assertEqual(tty.result()["answer"], "half-finished")

    def test_help_cannot_bypass_restart_gate(self):
        body = "c.page(1, 'Language', [])\nresult['answer'] = c.ask('Input', allow_restart=False, help_text='Language help')"
        with Terminal(body) as tty:
            tty.wait_for("Input: ")
            tty.send(b"half\x1bOR")
            tty.wait_for("Language help")
            tty.send(b"\x1bOP\x1bOR-finished\r")
            self.assertEqual(tty.result()["answer"], "half-finished")

    def test_output_failure_restores_terminal(self):
        body = ("class BrokenOutput:\n"
                "    def fileno(self): return 1\n"
                "    def write(self, text): raise BrokenPipeError('simulated disconnected terminal')\n"
                "    def flush(self): pass\n"
                "c.output = BrokenOutput()\n"
                "try:\n"
                "    c.ask('Secret', secret=True)\n"
                "except BrokenPipeError:\n"
                "    result['handled'] = True\n"
                "c.output = sys.stdout")
        with Terminal(body) as tty:
            self.assertTrue(tty.result()["handled"])

    def test_f3_help_enter_preserves_secret_without_echo(self):
        body = "c.page(2, 'Password', [])\nresult['correct'] = c.ask('Secret', secret=True, help_text='Secret entry help') == 'hidden-tail'"
        with Terminal(body) as tty:
            tty.wait_for("Secret: ")
            tty.send(b"hidden\x1bOR")
            tty.wait_for("Secret entry help")
            tty.send(b"\r-tail\r")
            self.assertTrue(tty.result()["correct"])
            self.assertNotIn(b"hidden", tty.output)

    def test_no_default_choice_does_not_advance_on_blank_enter(self):
        body = "c.page(3, 'Local operating system', [])\nresult['choice'] = c.choose([('1', 'Windows'), ('2', 'macOS'), ('3', 'Linux')])"
        with Terminal(body) as tty:
            tty.wait_for("Choice: ")
            tty.send(b"\r")
            tty.wait_for("Please choose: 1, 2, 3")
            self.assertIsNone(tty.process.poll())
            tty.send(b"3\r")
            self.assertEqual(tty.result()["choice"], "3")

    def test_bracketed_paste_is_atomic_and_handles_split_terminator(self):
        with Terminal(self.ASK) as tty:
            tty.wait_for("Input: ")
            tty.send(b"\x1b[200~ssh-ed25519 AAAA test@example\x1b[2")
            tty.wait_input(len(b"\x1b[200~ssh-ed25519 AAAA test@example\x1b[2"))
            tty.send(b"01~\r")
            self.assertEqual(tty.result()["answer"], "ssh-ed25519 AAAA test@example")

    def test_multiline_paste_cannot_execute_following_answer(self):
        with Terminal(self.ASK) as tty:
            tty.wait_for("Input: ")
            tty.send(b"\x1b[200~first\nsecond\x1b[201~")
            tty.wait_for("Paste one line without control characters.")
            self.assertIsNone(tty.process.poll())
            tty.send(b"valid\r")
            self.assertEqual(tty.result()["answer"], "valid")

    def test_paste_length_limit_preserves_subsequent_valid_input(self):
        body = "c.page(2, 'Limited input', [])\nresult['answer'] = c.ask('Input', max_length=8)"
        with Terminal(body) as tty:
            tty.wait_for("Input: ")
            tty.send(b"\x1b[200~01234567890\x1b[201~")
            tty.wait_for("The input is too long.")
            tty.send(b"valid\r")
            self.assertEqual(tty.result()["answer"], "valid")

    def test_resize_preserves_input_and_cursor_stays_in_bounds(self):
        with Terminal(self.ASK) as tty:
            tty.wait_for("Input: ")
            tty.send("Hälfte")
            tty.wait_for("Input: Hälfte")
            mark = len(tty.output)
            tty.resize(40, 10)
            tty.wait_for("Input: Hälfte", after=mark)
            short = bytes(tty.output[mark:])
            positions = re.findall(rb"\x1b\[(\d+);(\d+)H", short)
            self.assertTrue(positions)
            self.assertTrue(all(1 <= int(row) <= 10 and 1 <= int(col) <= 40 for row, col in positions))
            tty.resize(80, 24)
            tty.send("-fertig\r")
            self.assertEqual(tty.result()["answer"], "Hälfte-fertig")

    def test_tiny_window_keeps_keys_visible_and_data_survives(self):
        with Terminal(self.ASK, width=20, height=8) as tty:
            tty.wait_for("Input: ")
            self.assertIn(b"F1", tty.output)
            self.assertIn(b"F2", tty.output)
            self.assertIn(b"F3", tty.output)
            tty.send(b"before")
            tty.wait_for("Input: before")
            mark = len(tty.output)
            tty.resize(6, 3)
            tty.wait_for(b"\x1b[2JEnlar", after=mark)
            tty.send(b"-after")
            tty.wait_input(len(b"before-after"))
            tty.resize(80, 24)
            tty.wait_for("Input: before-after")
            tty.send(b"\r")
            self.assertEqual(tty.result()["answer"], "before-after")

    def test_progress_disables_restart_back_but_reports_help_and_cancel(self):
        body = ("c.progress(9, 'Installing', ['[OK] Preconditions checked', '> Installing package'])\n"
                "actions = []\n"
                "while True:\n"
                "    action = c.poll_action()\n"
                "    if action:\n"
                "        actions.append(action)\n"
                "    if action == 'cancel':\n"
                "        break\n"
                "    if action is None and not select.select([0], [], [], 10)[0]:\n"
                "        raise TimeoutError('No input event from PTY test driver')\n"
                "result['actions'] = actions")
        with Terminal(body) as tty:
            tty.wait_for("Please wait")
            tty.send(b"\x1bOP\x1bOQ\x1bOR\x03")
            self.assertEqual(tty.result()["actions"], ["help", "cancel"])
            self.assertIn(b"This action is unavailable", tty.output)

    def test_progress_cancel_gate_remains_closed_until_safe_boundary(self):
        body = ("c.progress(9, 'Critical action', ['Working'], allow_cancel=False)\n"
                "actions = []\n"
                "while True:\n"
                "    action = c.poll_action()\n"
                "    if action:\n"
                "        actions.append(action)\n"
                "    if action == 'help':\n"
                "        break\n"
                "    if action is None and not select.select([0], [], [], 10)[0]:\n"
                "        raise TimeoutError('No input event from PTY test driver')\n"
                "result['actions'] = actions\n"
                "c.progress(9, 'Safe boundary', ['May cancel'], allow_cancel=True)\n"
                "while True:\n"
                "    action = c.poll_action()\n"
                "    if action:\n"
                "        result['safe_action'] = action\n"
                "        break\n"
                "    if not select.select([0], [], [], 10)[0]:\n"
                "        raise TimeoutError('No safe-boundary input event')")
        with Terminal(body) as tty:
            tty.wait_for("Please wait")
            tty.send(b"\x03")
            tty.wait_for("finish safely")
            tty.send(b"\x1bOR")
            tty.wait_for("Safe boundary")
            tty.send(b"\x03")
            result = tty.result()
            self.assertEqual(result["actions"], ["help"])
            self.assertEqual(result["safe_action"], "cancel")

    def test_long_command_copy_view_preserves_exact_line(self):
        command = "ssh-keygen -t ed25519 -C 'hotstone user' -f '" + ("long-path/" * 16) + "id_ed25519'"
        body = f"c.log_view({command!r}, title='Command details', syntax=True)\nresult['closed'] = True"
        with Terminal(body, width=40, height=12) as tty:
            tty.wait_for("Command details")
            tty.send(b"p")
            tty.wait_for("return to the installer")
            self.assertIn(b"In A select the block above. Use Copy if needed.", tty.output)
            self.assertIn(command.encode(), tty.output)
            tty.send(b"\r\r")
            self.assertTrue(tty.result()["closed"])

    def test_command_view_highlights_tokens_and_no_color_disables_it(self):
        command = 'ssh-keygen -f "$HOME/key" # local only'
        body = f"c.log_view({command!r}, title='Command details', syntax=True)\nresult['closed'] = True"
        for color in (True, False):
            with self.subTest(color=color), Terminal(body, env={} if color else {"NO_COLOR": "1"}) as tty:
                tty.wait_for("Command details")
                tty.wait_for("# local only")
                if color:
                    self.assertIn(b"38;5;187", tty.output)  # command/yellow
                    self.assertIn(b"38;5;173", tty.output)  # string/orange
                    self.assertIn(b"38;5;117", tty.output)  # variable/light blue
                    self.assertIn(b"38;5;71", tty.output)  # comment/green
                else:
                    self.assertNotIn(b"38;5", tty.output)
                    self.assertIn(command.encode(), tty.output)
                tty.send(b"\r")
                self.assertTrue(tty.result()["closed"])

    def test_german_toolbar_and_no_color_setting(self):
        with Terminal(self.ASK, language="de", env={"NO_COLOR": "1"}) as tty:
            tty.wait_for("Input: ")
            self.assertIn("Abbrechen".encode(), tty.output)
            self.assertIn("Zurück".encode(), tty.output)
            self.assertIn(b"Setup neu starten", tty.output)
            self.assertNotIn(b"38;5", tty.output)
            tty.send(b"ok\r")
            self.assertEqual(tty.result()["answer"], "ok")

    def test_dumb_terminal_has_no_ansi_output(self):
        with Terminal(self.ASK, env={"TERM": "dumb"}) as tty:
            tty.wait_for("Input: ")
            tty.send(b"ok\r")
            self.assertEqual(tty.result()["answer"], "ok")
            self.assertNotIn(b"\x1b", tty.output)


if __name__ == "__main__":
    unittest.main()
