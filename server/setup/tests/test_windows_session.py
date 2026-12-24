"""Step 4/7 contract between the server terminal and a verified PowerShell window."""
import base64
from dataclasses import replace
import hashlib
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src" / "hotstone-login"))
import setup_windows as windows
from setup_config import Settings
from setup_ui import safe_text
from test_wizard import FakeUI
from test_ui import Terminal

PUBLIC = "ssh-ed25519 " + base64.b64encode(
    b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + bytes(range(32))).decode("ascii")


def fingerprint(value):
    return "SHA256:" + base64.b64encode(hashlib.sha256(value).digest()).decode("ascii").rstrip("=")


SETTINGS = Settings("thomo", "0.0.0.0", 2223, Path("/unused"), destination="192.0.2.42", terminal="windows")
PINS = {"client": fingerprint(b"client"), "host": fingerprint(base64.b64decode(PUBLIC.split()[1])),
        "host_public": PUBLIC + " ignored comment"}


class WindowsSessionTests(unittest.TestCase):
    def test_digest_and_verifier(self):
        body = windows.session_source()
        self.assertEqual(body, safe_text(body))
        self.assertNotIn("\r", body)
        self.assertNotIn("@HOTSTONE_", body)
        verifier = windows.verifier()
        self.assertEqual(verifier.count(windows.SESSION_SHA256), 1)
        self.assertEqual(hashlib.sha256(body.encode("ascii")).hexdigest().upper(), windows.SESSION_SHA256)
        self.assertLessEqual(len(verifier.splitlines()), 20)
        self.assertLessEqual(max(map(len, verifier.splitlines())), 78)
        for code in (verifier, windows.verifier(offline=True)):
            self.assertNotIn("Get-Clipboard", code)
            self.assertNotIn("Copy the HotStone text", code)
            self.assertLess(code.index("-cne $pin"), code.index("Read-Host '[OK]"))
            self.assertLess(code.index("-cne 'LOAD'"), code.index("::Create($s)"))
        self.assertIn(windows.SESSION_URL, verifier)
        self.assertIn("AllowAutoRedirect=$false", verifier)
        self.assertIn("MaxResponseContentBufferSize=65536", verifier)
        self.assertNotIn("HttpClient", windows.verifier(offline=True))
        self.assertLess(verifier.index("-cne 'LOAD'"), verifier.index("::Create($s)"))
        self.assertNotRegex(verifier + body, r"(?i)Invoke-Expression|ExecutionPolicy|Invoke-WebRequest|DownloadString")
        self.assertNotIn(SETTINGS.destination, verifier + body)

    def test_modified_installer_source_is_not_silently_trusted(self):
        windows.session_source.cache_clear()
        with patch.object(windows, "SESSION_SHA256", "0" * 64), self.assertRaises(ValueError):
            windows.session_source()
        self.assertTrue(windows.session_source())

    def test_ssh_security_options(self):
        source = windows.session_source()
        for option in ("'-S', 'none'", "'-F', 'none'", "ControlMaster=no", "IdentitiesOnly=yes",
                       "IdentityAgent=none", "StrictHostKeyChecking=yes", "HostKeyAlias=hotstone-setup-pin",
                       "HostKeyAlgorithms=ssh-ed25519", "PreferredAuthentications=publickey",
                       "PasswordAuthentication=no", "KbdInteractiveAuthentication=no",
                       "UserKnownHostsFile=known_hosts", "GlobalKnownHostsFile=none",
                       "KnownHostsCommand=none", "VerifyHostKeyDNS=no", "UpdateHostKeys=no"):
            self.assertIn(option, source)
        self.assertNotIn("StrictHostKeyChecking=no", source)
        self.assertNotIn("accept-new", source)

    def test_command_and_public_lines(self):
        command, data = windows.connection_data(SETTINGS, PINS)
        self.assertEqual(command, "Connect-HotStone -Server 192.0.2.42 -Port 2223 -User thomo")
        self.assertEqual(data, "LOGIN " + PINS["client"] + "\nHOST " + PUBLIC.split()[1])
        self.assertEqual([len(x) for x in data.splitlines()], [56, 73])
        self.assertIn("-Server '2001:db8::1'", windows.connection_data(
            replace(SETTINGS, destination="2001:db8::1"), PINS)[0])

    def test_invalid_values_never_form_commands(self):
        for fields in ({"destination": "localhost"}, {"destination": "host;echo"},
                       {"destination": "-oProxyCommand"}, {"user": "x$(echo)"},
                       {"port": True}, {"port": -1}, {"port": 65536}):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                windows.connection_data(replace(SETTINGS, **fields), PINS)
        for fields in ({"host": PINS["client"]}, {"client": ""}, {"client": PINS["client"] + "\n"},
                       {"host_public": "ssh-rsa AA=="}, {"host_public": PUBLIC + "\nextra"}):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                windows.connection_data(SETTINGS, {**PINS, **fields})

    def test_long_dns_name_stays_in_one_block(self):
        name = "a" * 60 + ".example"
        settings = replace(SETTINGS, destination=name)
        command, _ = windows.connection_data(settings, PINS)
        self.assertEqual(command, "Connect-HotStone -Port 2223 -User thomo")
        ui = FakeUI(("ask", ""))
        windows.login_page(ui, settings, PINS, True)
        block = ui.logs[-1][0]
        self.assertEqual("".join(l[7:] for l in block.splitlines() if l.startswith("SERVER ")), name)
        self.assertIn(PINS["client"], block)
        self.assertNotIn("Get-Clipboard", block)

    def test_reuse_mode_and_session_recovery(self):
        ui = FakeUI(("ask", ""), ("ask", ""))
        windows.prepare_session(ui)
        self.assertEqual(windows.key_page(ui, "3"), "")
        self.assertIn("[B | PowerShell]  Use-HotStoneKey", ui.pages[-1][2])
        self.assertEqual(len(ui.logs), 1)
        ui = FakeUI(("ask", "R"), ("ask", ""), ("ask", ""), ("ask", ""))
        windows.login_page(ui, SETTINGS, PINS, True)
        self.assertEqual(len(ui.logs), 2)
        self.assertIn("[B | PowerShell]  Use-HotStoneKey", ui.pages[-2][2])
        self.assertTrue(all(not q[2]["allow_restart"] and not q[2]["allow_back"] for q in ui.questions))

    def test_80x24_verifier_fits_and_resizes(self):
        body = ("from setup_windows import verifier\n"
                "c.copy_panel(verifier(), 'Select block', 'End of block')\nresult['closed'] = True")
        with Terminal(body, width=60, height=16) as tty:
            tty.wait_for("Enlarge Window A")
            self.assertNotIn(b"$pin=", tty.output)
            tty.resize(80, 24)
            tty.wait_for("End of block")
            displayed = safe_text(tty.output.decode().replace("\r", ""))
            self.assertIn(windows.verifier(), displayed)
            self.assertEqual(displayed.count("$pin="), 1)
            tty.send(b"\r")
            self.assertTrue(tty.result()["closed"])

    def test_copy_panel_cancel_and_back(self):
        for key, action in ((b"\x1bOQ", "back"), (b"\x03", "cancel")):
            with Terminal("c.copy_panel('example', 'Select block', 'End of block')") as tty:
                tty.wait_for("End of block")
                tty.send(key)
                self.assertEqual(tty.result()["navigation"], action)

    def test_fido2_terminal_pages_and_hidden_input_fit_80x24(self):
        for page, command in (('new-sk', 'New-HotStoneKey'), ('existing-sk', 'Use-HotStoneKey')):
            with self.subTest(page=page), Terminal(
                    f"from setup_windows import key_page\nresult['key'] = key_page(c, {page!r})") as tty:
                tty.wait_for("Public sk-ssh-ed25519 line")
                import re
                # Command and option have separate syntax colors in the terminal.
                visible = re.sub(rb"\x1b\[[0-9;]*m", b"", bytes(tty.output))
                self.assertIn((command + " -Fido2").encode(), visible)
                self.assertIn(b"Copy-HotStonePublicKey", tty.output)
                self.assertNotIn(b"scroll text", tty.output)
                tty.send(b"hidden-marker\r")
                tty.wait_for("RESULT:")
                self.assertNotIn(b"hidden-marker", tty.output.split(b"RESULT:")[0])
                self.assertEqual(tty.result()["key"], "hidden-marker")
        body = ("from setup_windows import login_page\nfrom types import SimpleNamespace\n"
                f"login_page(c, SimpleNamespace(destination='192.0.2.42', port=2223, user='thomo', require_fido2=True), {PINS!r}, True)\n"
                "result['done'] = True")
        with Terminal(body) as tty:
            tty.wait_for("R to reload")
            self.assertIn(b"FIDO2 PIN", tty.output)
            tty.send(b"\r")
            tty.wait_for("report success")
            self.assertIn(b"PIN and touch", tty.output)
            self.assertNotIn(b"scroll text", tty.output)
            tty.send(b"\r")
            self.assertTrue(tty.result()["done"])

    def test_actual_key_and_connection_views_fit(self):
        body = ("from setup_windows import key_page\n"
                "result['key'] = key_page(c, '1')")
        with Terminal(body) as tty:
            tty.wait_for("Public ssh-ed25519 line")
            self.assertIn(b"New-HotStoneKey", tty.output)
            self.assertIn(b"Copy-HotStonePublicKey", tty.output)
            self.assertNotIn(b"scroll text", tty.output)
            tty.send(b"hidden-marker\r")
            tty.wait_for("RESULT:")
            self.assertNotIn(b"hidden-marker", tty.output.split(b"RESULT:")[0])
            self.assertEqual(tty.result()["key"], "hidden-marker")
        body = ("from setup_windows import login_page\nfrom types import SimpleNamespace\n"
                f"login_page(c, SimpleNamespace(destination='192.0.2.42', port=2223, user='thomo'), {PINS!r}, False)\n"
                "result['done'] = True")
        with Terminal(body) as tty:
            tty.wait_for("R to reload")
            tty.send(b"\r")
            tty.wait_for("report success")
            self.assertIn(b"[B | PowerShell]", tty.output)
            self.assertIn(b"[B | Linux]", tty.output)
            self.assertIn(b"Server key    " + PINS["host"].encode("ascii"), tty.output)
            for line in (*windows.connection_block(SETTINGS, PINS).splitlines(), PINS["host"]):
                self.assertIn(line.encode("ascii"), tty.output)
            self.assertNotIn(b"scroll text", tty.output)
            tty.send(b"\r")
            self.assertTrue(tty.result()["done"])

    def test_window_a_copy_guide_across_terminal_modes(self):
        body = ("from setup_windows import prepare_session\n"
                "prepare_session(c)\nresult['ready']=True")
        for term in ("xterm-256color", "xterm", "putty", "linux", "vt100"):
            with self.subTest(term=term), Terminal(body, env={"TERM": term}) as tty:
                tty.wait_for("Enter to show the block")
                self.assertIn(b"This terminal or tab running setup on the server", tty.output)
                self.assertIn(b"choose Copy", tty.output)
                self.assertNotIn(b"scroll text", tty.output)
                tty.send(b"\r")
                tty.wait_for("R for help")
                screen = bytes(tty.output).replace(b"\r", b"")
                self.assertIn(b"1. [A | Setup]", screen)
                self.assertIn(b"Use Copy if needed", screen)
                self.assertIn(b"[B | PowerShell]", screen)
                self.assertIn(windows.verifier().encode(), screen)
                self.assertNotIn(b"Full path", screen)
                self.assertNotIn(b"Path, Enter", screen)
                self.assertNotIn(b"putty", screen.lower())
                tty.send(b"READY\r")
                self.assertTrue(tty.result()["ready"])

    def test_ctrl_c_keeps_verified_copy_step_and_empty_enter_cannot_advance(self):
        body = ("from setup_windows import prepare_session\nc.confirm_discard=True\n"
                "prepare_session(c)\nresult['ready']=True")
        with Terminal(body) as tty:
            tty.wait_for("Enter to show the block")
            tty.send(b"\r")
            i = tty.wait_for("WAIT for [READY]")
            self.assertIn(b"Select the code below. Use Copy if needed.", tty.output)
            self.assertIn(b"No Ctrl+C", tty.output)
            self.assertNotIn(b"Enlarge Window A", tty.output)
            tty.send(b"\x03")
            tty.wait_for("Ctrl+C asks to stop", after=i)
            i = tty.wait_for("Keep working")
            tty.send(b"\r")
            i = tty.wait_for("WAIT for [READY]", after=i)
            tty.send(b"\r")
            tty.wait_for("WAIT for [READY]", after=i)
            self.assertNotIn(b"RESULT:", tty.output)
            tty.send(b"ready\r")
            self.assertTrue(tty.result()["ready"])

    def test_wrong_text_retry_can_choose_offline_without_discarding_draft(self):
        with Terminal("import setup_windows\nsetup_windows.prepare_session(c)\nresult['ok']=True") as tty:
            tty.wait_for("Enter to show the block")
            tty.send(b"\r")
            tty.wait_for("WAIT for [READY]")
            tty.send(b"r\r")
            tty.wait_for("Enter to retry")
            tty.send(b"o\r")
            tty.wait_for("Enter for the offline block")
            tty.send(b"\r")
            tty.wait_for("Full path to windows-session-12-2.txt")
            tty.send(b"READY\r")
            self.assertTrue(tty.result()["ok"])

    def test_default_and_retry_both_download_in_steps_4_and_7(self):
        for step in (4, 7):
            body = f"import setup_windows\nsetup_windows.prepare_session(c, {step})\nresult['ok']=True"
            with self.subTest(step=step), Terminal(body) as tty:
                tty.wait_for("Enter to show the block")
                tty.send(b"\r")
                tty.wait_for("WAIT for [READY]")
                self.assertIn(windows.verifier().encode(), bytes(tty.output).replace(b"\r", b""))
                tty.send(b"r\r")
                offset = tty.wait_for("Enter to retry")
                tty.send(b"\r")
                tty.wait_for("WAIT for [READY]", after=offset)
                screen = bytes(tty.output).replace(b"\r", b"")
                # Typing R can redraw the previous view. Inspect the new page independently.
                self.assertIn(windows.verifier().encode(), bytes(tty.output[offset:]).replace(b"\r", b""))
                self.assertNotIn(b"Full path", screen)
                tty.send(b"READY\r")
                self.assertTrue(tty.result()["ok"])

    def test_offline_is_an_explicit_choice_then_enter_restores_download(self):
        with Terminal("import setup_windows\nsetup_windows.prepare_session(c)\nresult['ok']=True") as tty:
            tty.wait_for("Enter to show the block")
            tty.send(b"o\r")
            tty.wait_for("Enter for the offline block")
            self.assertIn(windows.SESSION_URL.encode(), tty.output)
            tty.send(b"\r")
            tty.wait_for("R for help")
            self.assertIn(windows.verifier(offline=True).encode(), bytes(tty.output).replace(b"\r", b""))
            self.assertNotIn(b"GetByteArrayAsync", tty.output)
            tty.send(b"r\r")
            offset = tty.wait_for("Enter to retry")
            tty.send(b"\r")
            tty.wait_for("WAIT for [READY]", after=offset)
            self.assertIn(windows.verifier().encode(), bytes(tty.output[offset:]).replace(b"\r", b""))
            tty.send(b"READY\r")
            self.assertTrue(tty.result()["ok"])

    def test_fido2_public_line_survives_windows_paste(self):
        from login_keys import public_line, SecurityKey
        line = public_line(SecurityKey(bytes(range(32)))).strip()
        body = ("import setup_windows\n"
                "from login_keys import login_public, check_login_mode\n"
                "key = setup_windows.fido_key_page(c,'new-sk')\n"
                "check_login_mode(login_public(key.encode()), True)\n"
                "result['ok']=True")
        for payload in (line, b'\x1b[200~' + line + b'\r\n\x1b[201~'):
            with Terminal(body) as tty:
                tty.wait_for("Public sk-ssh-ed25519 line")
                tty.send(payload + b'\r')
                self.assertTrue(tty.result()["ok"])
                self.assertNotIn(line, tty.output)

    def test_step7_ctrl_c_does_not_close_a_finished_setup(self):
        body = ("from setup_windows import login_page\nfrom types import SimpleNamespace\n"
                "c.confirm_exit=True\n"
                f"login_page(c, SimpleNamespace(destination='192.0.2.42',port=2223,user='thomo'),{PINS!r}, True)\n"
                "result['ok']=True")
        with Terminal(body) as tty:
            tty.wait_for("R to reload")
            tty.send(b"\r")
            i = tty.wait_for("report success")
            tty.send(b"\x03")
            tty.wait_for("HotStone is installed", after=i)
            i = tty.wait_for("Keep working")
            tty.send(b"\r")
            tty.wait_for("report success", after=i)
            tty.send(b"\r")
            self.assertTrue(tty.result()["ok"])

    def test_long_target_fits_an_eighty_column_copy_page(self):
        name = ".".join(["a"*63, "b"*63, "c"*63, "d"*61])
        settings = replace(SETTINGS,destination=name,user="a"*32)
        block = windows.connection_block(settings,PINS)
        self.assertLessEqual(max(map(len,block.splitlines())),78)
        self.assertEqual(len(block.splitlines()),12)
        self.assertIn("\nHOST ",block)
        self.assertTrue(block.endswith("\n'@\n}"))
