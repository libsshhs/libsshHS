"""Preview 11. Terminal interaction, host state and the two-login handover."""
from pathlib import Path
import re
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src" / "hotstone-login"))
import setup_finish as finish
import setup_switch as switch
from test_ui import Terminal
from test_windows_session import PINS, SETTINGS

SELECTED = "\x1b[0;38;5;231;48;5;24m"  # editor list selection (white on 24)


class CompactTerminalTests(unittest.TestCase):
    def test_arrow_keys_and_attached_footer_in_tall_putty(self):
        body = """c.page(5, 'Plan', ['First line'])
result['key'] = c.choose([('1','Prepare'),('2','Keep')],default='2')"""
        with Terminal(body, 155, 59) as tty:
            tty.wait_for("Choice [2]")
            tty.send(b"\x1b[A")
            tty.wait_for(SELECTED + "1  Prepare")
            tty.send(b"\r")
            self.assertEqual(tty.result()["key"], "1")
            rows = re.findall(rb"\x1b\[(\d+);\d+H", tty.output)
            self.assertTrue(rows)
            # Attached status bar: below the nine activity entries, far above row 59.
            self.assertLessEqual(max(map(int, rows)), 13)

    def test_right_left_edit_selected_setting_in_place(self):
        body = """c.page(5, 'Settings', [])
def rotate(k,d):
    result.setdefault('events', []).append([k,d])
    return [('1','One'),('2','Changed')]
c.settings_menu([('1','One'),('2','Two')], rotate, 'Help')"""
        with Terminal(body) as tty:
            tty.wait_for("Choice [1]")
            tty.send(b"\x1b[B\x1b[C")
            tty.wait_for(SELECTED + "2  Changed")
            tty.send(b"\x1b[D\r")
            self.assertEqual(tty.result()['events'], [['2',1],['2',-1]])

    def test_discard_safe_default_preserves_typed_field(self):
        body = """c.confirm_discard = True
c.page(2, 'Name', [])
result['answer'] = c.ask('Account')"""
        for key in (b"\x1b", b"\x1bOP"):
            with self.subTest(key=key), Terminal(body) as tty:
                tty.wait_for("Account")
                tty.send(b"typed" + key)
                i = tty.wait_for("Keep working")
                tty.send(b"\r")
                tty.wait_for("typed", after=i)
                tty.send(b"-suffix\r")
                self.assertEqual(tty.result()["answer"], "typed-suffix")

    def test_discard_confirmed_from_copy_panel(self):
        body = """c.confirm_discard = True
c.page(4, 'Verifier', [])
c.copy_panel('data','Title','Continue here')"""
        with Terminal(body) as tty:
            tty.wait_for("Continue here")
            tty.send(b"\x1b")
            tty.wait_for("Keep working")
            tty.send(b"2\r")
            self.assertEqual(tty.result()["navigation"], "cancel")

    def test_secret_length_is_hidden(self):
        with Terminal("c.page(2, 'Password', [])\nc.ask('Secret',secret=True)") as tty:
            tty.wait_for("Secret")
            tty.send(b"abck1abcdef")
            tty.wait_for("****")
            tty.send(b"\r")
            tty.result()
            self.assertNotIn(b"abck", tty.output)
            self.assertEqual(set(re.findall(rb"\*+", tty.output)), {b"****"})

    def test_full_listen_ip_visible_in_80_columns(self):
        with Terminal("c.page(3,'Listen',[])\nresult['ip']=c.ask('Listen address on this server','192.0.2.115')") as tty:
            tty.wait_for("Listen address on this server [192.0.2.115]")
            tty.send(b"\r")
            self.assertEqual(tty.result()["ip"],"192.0.2.115")

    def test_question_fits_and_empty_enter_does_not_authorize(self):
        label = "Have you compared the whole login fingerprint in both windows?"
        with Terminal("c.page(4, 'Check', [])\nresult['ok']=c.yes(" + repr(label) + ")") as tty:
            tty.wait_for(label)
            tty.send(b"\r")
            self.assertFalse(tty.result()["ok"])


class EditorLayoutTests(unittest.TestCase):
    """Preview 11. Dark editor layout with classic fallbacks."""
    BODY = """c.page(4, 'Verify the key', ['1. Compare the value.', '   SHA256:fixture'])
result['ok'] = c.yes('Does the entire fingerprint match?')"""

    def test_editor_chrome_activity_bar_and_status_badge(self):
        with Terminal(self.BODY) as tty:
            tty.wait_for("Choice [2]")
            for needle in ("HOTSTONE", "WINDOW A", "\u25c7 ", "Verify the key", "Setup \u203a Step 4",
                           " 1\u2713", " 3\u2713", "\u258c", " 9 ", " Step 4/9 ", SELECTED + "2  No"):
                self.assertIn(needle.encode(), tty.output, needle)
            # The instruction number moves into the gutter; the text keeps its words.
            self.assertIn(b" 1 \x1b[0;38;5;252;48;5;234mCompare the value.", tty.output)
            self.assertNotIn(b"[####.....]", tty.output)
            tty.send(b"\r")
            self.assertFalse(tty.result()["ok"])

    def test_putty_default_term_gets_editor_but_linux_console_does_not(self):
        for term, editor in (("xterm", True), ("putty", True), ("linux", False)):
            with self.subTest(term=term), Terminal(self.BODY, env={"TERM": term}) as tty:
                tty.wait_for("Choice [2]")
                self.assertEqual(b" Step 4/9 " in tty.output, editor)
                self.assertEqual(b"[####.....]" in tty.output, not editor)
                tty.send(b"\r")
                self.assertFalse(tty.result()["ok"])

    def test_no_color_and_non_utf8_keep_classic_layout(self):
        for env in ({"NO_COLOR": "1"}, {"PYTHONIOENCODING": "latin-1"}):
            with self.subTest(env=env), Terminal(self.BODY, env=env) as tty:
                tty.wait_for("Choice [2]")
                self.assertIn(b"[####.....]", tty.output)
                self.assertNotIn("\u25c6".encode(), tty.output)
                tty.send(b"\r")
                self.assertFalse(tty.result()["ok"])

    def test_screen_that_only_fits_classic_layout_does_not_scroll(self):
        # 17 body rows fit at 80x24. Lines of 76 characters wrap only in the
        # narrower editor column, so this page keeps the classic layout.
        lines = ["x" * 37 + " " + "y" * 38] * 17
        body = f"c.page(3, 'Dense', {lines!r})\nresult['a'] = c.ask('Input')"
        with Terminal(body) as tty:
            tty.wait_for("Input: ")
            self.assertIn(b"[###......]", tty.output)
            self.assertNotIn(b"scroll text", tty.output)
            tty.send(b"ok\r")
            self.assertEqual(tty.result()["a"], "ok")


class WindowPromptTests(unittest.TestCase):
    def test_handover_command_and_window_survive_all_layouts(self):
        for clock, arg in (("", "Switch"), ("04:51", "Confirm")):
            lines = finish._windows_handover("   thomo@192.0.2.42   TCP 2223", PINS["host"], clock)
            command = "Connect-HotStone -" + arg
            i = lines.index("[B | PowerShell]  " + command)
            self.assertEqual((lines[i-1], lines[i+1]), ("", ""))
            self.assertIn("PS C:\\...>", "\n".join(lines[:i]))
            self.assertTrue(any("type exit" in l for l in lines[:i]))
            self.assertIn("[B | PowerShell]  " + arg.upper(), lines)
            self.assertLessEqual(len(lines), 17)
            body = f"c.page(8, 'Access', {lines!r})\nresult['ok']=c.ask('Enter to check')"
            for env in ({"TERM": "xterm"}, {"TERM": "linux"}, {"NO_COLOR": "1"}):
                with self.subTest(clock=clock, env=env), Terminal(body, env=env) as tty:
                    tty.wait_for("Enter to check")
                    raw = tty.output.decode()
                    content = re.sub(r"\x1b\[[\d;?]*[A-Za-z]", "", raw)
                    self.assertIn("[B | PowerShell]  " + command, content)
                    self.assertIn("[A | Setup]  Enter to check", content)
                    self.assertNotIn("scroll text", content)
                    self.assertIn(PINS["host"], content)
                    if "NO_COLOR" not in env:
                        self.assertRegex(raw, r"\x1b\[[0-9;]+mConnect-HotStone\x1b\[")
                    tty.send(b"\r")
                    self.assertEqual(tty.result()["ok"], "")

    def test_first_windows_instructions_fit_without_scrolling(self):
        with Terminal("import setup_windows\nsetup_windows.prepare_session(c)") as tty:
            tty.wait_for("Enter to show the block")
            self.assertNotIn(b"scroll text", tty.output)
            self.assertIn(b"[PC | Run]", tty.output)
            self.assertIn(b"checks SHA-256", tty.output)
            self.assertNotIn(b"Full path", tty.output)
            tty.send(b"\r")
            tty.wait_for("R for help")
            tty.send(b"READY\r")
            self.assertTrue(tty.result()["terminal_restored"])

    def test_plain_prompt_is_separate_and_answer_stays_private(self):
        from setup_ui import Console
        from io import StringIO
        out = StringIO()
        with Console(plain=True, input_stream=StringIO("abcSECRET\n"), output_stream=out) as c:
            c.page(2, "Password", ["1. Choose a password and press Enter."])
            self.assertEqual(c.ask("Password", secret=True), "abcSECRET")
        self.assertIn("\n\n[A | Setup]  Password: ", out.getvalue())
        self.assertNotIn("abcSECRET", out.getvalue())

    def test_copy_labels_do_not_enter_powershell_code(self):
        import setup_windows as w
        for mode in (False, True):
            blk = w.verifier(mode)
            self.assertLessEqual(max(map(len,blk.splitlines())),78)
            self.assertLessEqual(len(blk.splitlines()),20)
        block = w.connection_block(SETTINGS, PINS)
        self.assertNotIn("[B |", block)
        self.assertNotIn("[A |", block)
        body = ("from setup_windows import login_page\nfrom types import SimpleNamespace\n"
                f"login_page(c, SimpleNamespace(destination='192.0.2.42',port=2223,user='thomo'),{PINS!r}, True)")
        with Terminal(body) as tty:
            tty.wait_for("R to reload")
            tty.send(b"\r")
            tty.wait_for("report success")
            frame = re.sub(r"\x1b\[[\d;?]*[A-Za-z]", "", tty.output.decode().replace("\r",""))
            self.assertIn("\n\n"+block+"\n", frame)
            self.assertIn("[B | Linux]  id -un\n[B | Linux]  sudo -l\n[B | Linux]  exit", frame)
            self.assertIn("[A | Setup]  Press Enter", frame)
            tty.send(b"\r")
            self.assertTrue(tty.result()["terminal_restored"])


class HandoverDisplayTests(unittest.TestCase):
    def status(self, *, pending=False, request=False, outcome=None, usec=0, boot="A", failure=None):
        data = {"usec": 21, "boot": "A", "outcome": outcome}
        with patch.object(switch, "PENDING") as p, patch.object(switch, "RESULT") as r, \
             patch.object(switch, "REQUEST") as q, patch.object(switch, "read_pending", return_value=data, side_effect=failure), \
             patch.object(switch, "stamp", return_value={"usec": 21 + usec, "boot": boot}):
            p.exists.return_value, r.exists.return_value, q.exists.return_value = pending, outcome is not None, request
            return finish.switch_state()

    def test_older_confirmation_cannot_override_new_request(self):
        self.assertEqual(self.status(request=True, outcome="confirmed"), ("prepared", ""))
        self.assertEqual(self.status(pending=True, request=True, outcome="confirmed"), ("starting", ""))

    def test_display_deadline_uses_server_clock(self):
        for elapsed, clock in [(0, "05:00"), (60_000_000, "04:00"), (299_999_999, "00:01")]:
            kind, text = self.status(pending=True, usec=elapsed)
            self.assertEqual(kind, "pending")
            self.assertTrue(text.startswith(clock))
            self.assertIn(" UTC", text)

    def test_expired_reboot_or_invalid_does_not_offer_confirmation(self):
        for change in ({"boot":"B"}, {"usec":-1}, {"usec":300_000_000}):
            self.assertEqual(self.status(pending=True, **change), ("recovering", ""))
        self.assertEqual(self.status(pending=True, failure=ValueError()), ("pending", ""))

    def test_only_durable_results_are_success(self):
        for outcome in ("confirmed", "restored"):
            self.assertEqual(self.status(outcome=outcome), (outcome, ""))
        self.assertEqual(self.status(outcome="unrecognized"), ("unknown", ""))
        self.assertEqual(self.status(), ("unknown", ""))

    def test_restore_and_two_distinct_commands(self):
        ui = Mock()
        ui.ask.return_value = ""
        states = [("prepared",""), ("pending","03:45"), ("recovering",""), ("restored","")]
        with patch.object(finish, "switch_state", side_effect=states), patch.object(finish, "unit_rows", return_value=[]):
            finish.handover(ui, SETTINGS, PINS)
        pages = ["\n".join(call.args[2]) for call in ui.page.call_args_list]
        self.assertIn("Connect-HotStone -Switch", pages[0])
        self.assertNotIn("-Confirm", pages[0])
        self.assertIn("Connect-HotStone -Confirm", pages[1])
        self.assertIn("03:45", pages[1])
        for page in pages[:2]:
            self.assertIn(SETTINGS.user + "@", page)
            self.assertIn("TCP " + str(SETTINGS.port), page)
            self.assertIn(PINS["host"], page)
        self.assertNotIn("-Confirm", pages[2])
        self.assertIn("[RESTORED]", pages[3])

    def test_unavailable_state_is_never_translated_to_disabled(self):
        with patch.object(finish, "ctl", side_effect=[OSError(), "", "UnitFileState=enabled",
                                                       "ActiveState=active", "LoadState=not-found"]):
            table = finish.unit_rows()
        self.assertEqual(len(table), 5)
        self.assertNotIn("disabled", "\n".join(table))
        self.assertTrue(all("?" in line for line in table))

    def test_failed_or_skipped_pc_login_cannot_initiate_handover(self):
        ui = Mock()
        ui.choose.return_value = "1"
        with patch.object(finish, "pc_login", return_value=False), patch.object(finish, "handover") as change, \
             patch.object(finish, "switch_state", return_value=("prepared", "")), patch.object(finish, "unit_rows", return_value=[]):
            lines = finish.summary(ui, dict(settings=SETTINGS,pins=PINS,takeover=True), Mock(log_path="test.log"), "/config")
        change.assert_not_called()
        self.assertIn("not yet confirmed", lines[0])
        self.assertIn("prepared", lines[1])
        self.assertIn("Configuration    /config", lines)
