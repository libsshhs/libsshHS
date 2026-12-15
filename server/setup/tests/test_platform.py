"""Isolated configuration and local-PC instruction tests.

Linux scripts run with real OpenSSH keys inside temporary homes. Windows blocks
are structurally checked here; native PowerShell/macOS acceptance remains a
separate platform test, not a result implied by these Linux tests.
"""
from contextlib import redirect_stdout
from dataclasses import replace
import io
import os
from pathlib import Path
import pwd
import pty
import select
import signal
import time
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src" / "hotstone-login"))

from setup_config import Settings
from setup_guidance import connection as _connection, connection_script as _connection_script, destination, key_instructions, key_script, local_window
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HOST_PUBLIC = Ed25519PrivateKey.from_private_bytes(bytes([7]) * 32).public_key().public_bytes(
    serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()

def connection_script(*args, **kwargs):
    kwargs.setdefault("host_public", HOST_PUBLIC)
    return _connection_script(*args, **kwargs)

def connection(*args, **kwargs):
    kwargs.setdefault("host_public", HOST_PUBLIC)
    return _connection(*args, **kwargs)
from setup_i18n import set_language


def account(name="alice", uid=1000, shell="/bin/bash"):
    return pwd.struct_passwd((name, "x", uid, 1000, "", "/home/" + name, shell))


def example(**changes):
    return replace(Settings("alice", "192.0.2.10", 2222, Path("/etc/hotstone-login/alice.pub")), **changes)


class ConfigTests(unittest.TestCase):
    def setUp(self):
        set_language("en")
        self.lookup = patch("setup_config.pwd.getpwnam", return_value=account())
        self.lookup.start()
        self.addCleanup(self.lookup.stop)
        self.addCleanup(set_language, "en")

    def load_bytes(self, data):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp, "server.toml")
            path.write_bytes(data)
            return Settings.load(path)

    def test_existing_positional_fields_stay_compatible(self):
        settings = Settings("alice", "192.0.2.10", 2222, Path("/keys/a.pub"), False, "", False, "posix", "ssh.example.com")
        self.assertEqual(settings.language, "en")
        self.assertEqual(settings.ssh_policy, "keep-active")
        self.assertEqual(settings.terminal, "posix")
        settings.validate()

    def test_all_platforms_and_both_languages_roundtrip(self):
        for terminal in ("windows", "linux", "macos", "posix"):
            for language in ("de", "en"):
                for policy in ("keep-active", "deactivate"):
                    with self.subTest(terminal=terminal, language=language, policy=policy):
                        settings = example(terminal=terminal, language=language, ssh_policy=policy)
                        self.assertEqual(settings, self.load_bytes(settings.dump()))

    def test_legacy_config_keeps_openssh_active(self):
        old = example(terminal="posix").dump().split(b"\n[installer]")[0]
        settings = self.load_bytes(old)
        self.assertEqual(settings.ssh_policy, "keep-active")
        self.assertEqual(settings.language, "en")
        self.assertEqual(settings.terminal, "posix")

    def test_unknown_values_and_sections_are_rejected(self):
        for changes in ({"terminal": "autodetect"}, {"language": "fr"}, {"ssh_policy": "delete"},
                        {"port": True}, {"sftp": 1}, {"autostart": "yes"}, {"address": "224.0.0.1"},
                        {"user": "root"}, {"user": "x;whoami"}, {"authorized_key": Path("relative")}):
            with self.subTest(changes=changes), self.assertRaises((ValueError, TypeError)):
                example(**changes).validate()
        with self.assertRaises(ValueError):
            self.load_bytes(example().dump() + b'unexpected = "yes"\n')
        with self.assertRaises(ValueError):
            self.load_bytes(example().dump() + b"\n[unexpected]\nvalue = 1\n")

    def test_deferred_account_allows_only_a_new_syntactically_valid_user(self):
        with patch("setup_config.pwd.getpwnam", side_effect=KeyError("planned")):
            self.assertIsNone(example(user="planned").validate(require_account=False))
            with self.assertRaises(ValueError):
                example(user="planned").validate()
            with self.assertRaises(ValueError):
                self.load_bytes(example(user="planned").dump())
            for changes in ({"user": "root"}, {"user": "bad user"}, {"port": 0},
                            {"address": "not-an-address"}, {"terminal": "darwin"}, {"language": "xx"}):
                with self.subTest(changes=changes), self.assertRaises(ValueError):
                    example(**changes).validate(require_account=False)

    def test_deferred_account_does_not_allow_existing_root_alias_or_nologin(self):
        for existing in (account("alias", 0), account(shell="/usr/sbin/nologin"), account(shell="bash")):
            with patch("setup_config.pwd.getpwnam", return_value=existing), self.assertRaises(ValueError):
                example().validate(require_account=False)

    def test_destination_rejects_shell_and_local_only_addresses(self):
        for host in ("localhost", "a.localhost", "127.0.0.1", "::1", "0.0.0.0", "224.1.1.1",
                     "host;id", "$(id)", "-oProxyCommand=x", "a\nb", "fe80::1%eth0"):
            with self.subTest(host=host), self.assertRaises(ValueError):
                destination(host)
        for host in ("server.example.com", "192.0.2.10", "2001:db8::1"):
            self.assertEqual(destination(host), host)


class GuidanceTests(unittest.TestCase):
    def setUp(self):
        set_language("en")
        self.addCleanup(set_language, "en")

    def test_blocks_are_complete_and_syntax_valid_for_posix_shells(self):
        for language in ("de", "en"):
            set_language(language)
            for terminal in ("linux", "macos", "posix"):
                for create in (False, True):
                    block = key_script(terminal, create)
                    self.assertTrue(block.startswith("(") and block.endswith(")"))
                    self.assertNotIn("@@", block)
                    result = subprocess.run(["sh", "-n"], input=block, text=True, capture_output=True)
                    self.assertEqual(result.returncode, 0, result.stderr)
                for action in ("", "switch-openssh", "confirm", "rollback-openssh"):
                    block = connection_script(example(terminal=terminal), action, "SHA256:" + "A" * 43)
                    result = subprocess.run(["sh", "-n"], input=block, text=True, capture_output=True)
                    self.assertEqual(result.returncode, 0, result.stderr)

    def test_distinct_clipboard_strategies(self):
        linux = key_script("linux", False)
        mac = key_script("macos", False)
        windows = key_script("windows", False)
        legacy = key_script("posix", False)
        self.assertIn("wl-copy", linux)
        self.assertIn("xclip", linux)
        self.assertNotIn("pbcopy", linux)
        self.assertIn("pbcopy", mac)
        self.assertNotIn("wl-copy", mac)
        self.assertIn("Set-Clipboard", windows)
        self.assertNotIn("wl-copy", legacy)
        self.assertNotIn("pbcopy", legacy)

    def test_powershell_blocks_abort_on_native_failure_and_keep_paths_literal(self):
        for create in (False, True):
            block = key_script("windows", create)
            self.assertTrue(block.startswith("& {") and block.endswith("}"))
            self.assertIn("Get-Command ssh-keygen.exe", block)
            self.assertIn("if ($LASTEXITCODE -ne 0) { throw", block)
            self.assertIn("-LiteralPath", block)
            self.assertIn("Set-Clipboard -Value $HotStonePublic -ErrorAction Stop", block)
            self.assertNotIn("@@", block)
            self.assertNotIn("winget", block)
            self.assertNotIn("Invoke-WebRequest", block)
        self.assertIn("-ceq 'USE'", key_script("windows", True))

    def test_connection_does_not_bypass_host_verification_or_reuse_sessions(self):
        for terminal in ("windows", "linux", "macos", "posix"):
            block = connection_script(example(terminal=terminal), expected="SHA256:" + "A" * 43)
            for option in ("IdentitiesOnly=yes", "ControlMaster=no", "PasswordAuthentication=no", "StrictHostKeyChecking=yes"):
                self.assertIn(option, block)
            self.assertNotIn("StrictHostKeyChecking=no", block)
            self.assertIn("UserKnownHostsFile", block)
            self.assertIn(HOST_PUBLIC, block)
            self.assertIn("HostKeyAlias=hotstone-setup-pin", block)
            self.assertIn("KnownHostsCommand=none", block)
            self.assertNotIn("ProxyCommand", block)
            self.assertIn("SHA256:" + "A" * 43, block)
            self.assertIn("none", block)

    def test_inputs_cannot_inject_commands(self):
        for name in ("../../key", "x;touch nope", "$(id)", "-bad", "", "a" * 97):
            with self.subTest(name=name), self.assertRaises(ValueError):
                key_script("linux", True, name)
        for terminal in ("unix", "", None):
            with self.assertRaises(ValueError):
                key_script(terminal, True)
        with self.assertRaises(ValueError):
            connection_script(example(), "confirm;whoami")
        with self.assertRaises(ValueError):
            connection_script(example(), expected="bad'pin")
        with self.assertRaises(ValueError):
            connection_script(example(user="user;whoami"))
        with self.assertRaises(ValueError):
            connection_script(example(address="127.0.0.1"))

    def test_wrappers_and_user_prompts_are_translated(self):
        for language, phrase in (("de", "Privater Schlüssel"), ("en", "Private key")):
            set_language(language)
            self.assertIn(phrase, key_script("linux", True))
            output = io.StringIO()
            with redirect_stdout(output):
                key_instructions("macos", False)
                connection(example(terminal="macos"))
            self.assertIn("Fenster B" if language == "de" else "Window B", output.getvalue())
            self.assertIn("Mac", local_window("macos"))

    def test_compare_only_legacy_wrapper_does_not_copy_public_key(self):
        for terminal in ("windows", "linux", "macos", "posix"):
            output = io.StringIO()
            with redirect_stdout(output):
                key_instructions(terminal, False, compare_only=True)
            self.assertNotIn("Set-Clipboard", output.getvalue())
            self.assertNotIn("| wl-copy", output.getvalue())
            self.assertNotIn("| pbcopy", output.getvalue())
            self.assertIn("fingerprints", output.getvalue())


@unittest.skipUnless(shutil.which("ssh-keygen"), "OpenSSH client is needed for real temporary-key tests")
class LocalKeyExecutionTests(unittest.TestCase):
    def setUp(self):
        set_language("en")
        self.addCleanup(set_language, "en")
        self.temp = tempfile.TemporaryDirectory(prefix="hotstone local test ")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.home = self.root / "home with spaces"
        self.home.mkdir()
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.real_keygen = shutil.which("ssh-keygen")
        self.passphrase = "Local-strong-passphrase"
        self.env = {**os.environ, "HOME": str(self.home), "PATH": str(self.bin) + os.pathsep + os.environ["PATH"],
                    "DISPLAY": "", "WAYLAND_DISPLAY": ""}
        self.key = self.home / ".ssh" / "hotstone-server"

    def executable(self, name, contents):
        path = self.bin / name
        path.write_text(contents)
        path.chmod(0o700)
        return path

    def execute(self, script, stdin="", extra_env=None, passphrases=None):
        path = self.root / "test-script.sh"
        path.write_text(script)
        environment = {**self.env, **(extra_env or {})}
        replies = iter(passphrases) if passphrases is not None else None
        child, master = pty.fork()
        if child == 0:
            os.execvpe("sh", ["sh", str(path)], environment)
        output = bytearray()
        search_at = 0
        status = None
        eof_sent = False
        deadline = time.monotonic() + 15
        if stdin:
            os.write(master, stdin.encode())
        try:
            while time.monotonic() < deadline:
                if select.select([master], [], [], .05)[0]:
                    try:
                        part = os.read(master, 65536)
                    except OSError:
                        break
                    if not part:
                        break
                    output.extend(part)
                    text = output.decode(errors="replace")
                    import re
                    prompt = re.search(r"New key passphrase \(at least 12 characters\): |Repeat passphrase: |Enter passphrase(?: for [^\r\n]*)?: ", text[search_at:])
                    if prompt:
                        search_at += prompt.end()
                        reply = next(replies) if replies is not None else self.passphrase
                        os.write(master, (reply + "\n").encode())
                    elif not stdin and not eof_sent and "Type USE" in text:
                        os.write(master, b"\x04")
                        eof_sent = True
                if status is None:
                    done, code = os.waitpid(child, os.WNOHANG)
                    if done:
                        status = code
            if status is None:
                done, code = os.waitpid(child, os.WNOHANG)
                # The last PTY descriptor may close just before the shell's
                # exit status becomes waitable. Do not label that race timeout.
                while not done and time.monotonic() < deadline:
                    time.sleep(.01)
                    done, code = os.waitpid(child, os.WNOHANG)
                if done:
                    status = code
                else:
                    os.killpg(child, signal.SIGKILL)
                    _, status = os.waitpid(child, 0)
                    self.fail("Local command block timed out")
        finally:
            os.close(master)
            if status is None:
                try:
                    os.killpg(child, signal.SIGKILL)
                    os.waitpid(child, 0)
                except ProcessLookupError:
                    pass
        text = output.decode(errors="replace")
        return subprocess.CompletedProcess(["sh", str(path)], os.waitstatus_to_exitcode(status), text, text)

    def generate(self):
        result = self.execute(key_script("linux", True))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.key.is_file())
        return result

    def test_generation_outputs_only_public_key_and_private_permissions(self):
        result = self.generate()
        public = Path(str(self.key) + ".pub").read_text().strip()
        self.assertIn(public, result.stdout)
        self.assertIn("SHA256:", result.stdout)
        self.assertNotIn("BEGIN OPENSSH PRIVATE KEY", result.stdout)
        self.assertEqual(stat.S_IMODE(self.key.stat().st_mode), 0o600)
        self.assertIn("Manually copy", result.stdout)
        self.assertNotIn("Public key copied.", result.stdout)

    def test_explicit_reuse_preserves_both_files(self):
        self.generate()
        before = (self.key.read_bytes(), Path(str(self.key) + ".pub").read_bytes())
        result = self.execute(key_script("linux", True), "USE\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(before, (self.key.read_bytes(), Path(str(self.key) + ".pub").read_bytes()))

    def test_collision_never_overwrites_and_allows_new_name(self):
        self.generate()
        before = self.key.read_bytes()
        result = self.execute(key_script("linux", True), "new-key\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(before, self.key.read_bytes())
        self.assertTrue((self.home / ".ssh" / "new-key").is_file())
        result = self.execute(key_script("linux", True), "")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(before, self.key.read_bytes())

    def test_reuse_private_path_with_spaces(self):
        self.generate()
        result = self.execute(key_script("linux", False), str(self.key) + "\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("ssh-ed25519 ", result.stdout)

    def test_public_private_mismatch_is_rejected(self):
        self.generate()
        other = self.root / "different"
        subprocess.run([self.real_keygen, "-t", "ed25519", "-f", str(other), "-N", ""], check=True, capture_output=True)
        Path(str(self.key) + ".pub").write_bytes(Path(str(other) + ".pub").read_bytes())
        result = self.execute(key_script("linux", False), str(self.key) + "\n")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("does not match", result.stderr)
        self.assertNotIn("Public key copied", result.stdout)

    def test_keygen_failure_stops_success_and_clipboard_steps(self):
        marker = self.root / "clipboard-called"
        self.executable("ssh-keygen", "#!/bin/sh\nexit 42\n")
        self.executable("wl-copy", "#!/bin/sh\ntouch " + str(marker).replace(" ", "\\ ") + "\n")
        result = self.execute(key_script("linux", True), extra_env={"WAYLAND_DISPLAY": "test"})
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(marker.exists())
        self.assertNotIn("Public key copied", result.stdout)

    def test_clipboard_success_and_failure_are_reported_truthfully(self):
        self.generate()
        for code in (0, 1):
            self.executable("wl-copy", f"#!/bin/sh\ncat >/dev/null\nexit {code}\n")
            result = self.execute(key_script("linux", False), str(self.key) + "\n", {"WAYLAND_DISPLAY": "test"})
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual("Public key copied." in result.stdout, code == 0)
            self.assertEqual("Manually copy" in result.stdout, code != 0)

    def test_connection_checks_fingerprint_before_running_ssh(self):
        self.generate()
        info = subprocess.check_output([self.real_keygen, "-E", "sha256", "-lf", str(self.key)], text=True)
        pin = info.split()[1]
        marker = self.root / "ssh-arguments"
        self.executable("ssh", "#!/usr/bin/env python3\nimport json,sys\nfrom pathlib import Path\n"
                        f"Path({str(marker)!r}).write_text(json.dumps(sys.argv[1:]))\n")
        wrong = self.execute(connection_script(example(terminal="linux"), expected="SHA256:" + "A" * 43), "\n")
        self.assertNotEqual(wrong.returncode, 0)
        self.assertFalse(marker.exists())
        right = self.execute(connection_script(example(terminal="linux"), expected=pin), "\n")
        self.assertEqual(right.returncode, 0, right.stderr)
        import json
        args = json.loads(marker.read_text())
        self.assertIn(str(self.key), args)
        self.assertIn("alice@192.0.2.10", args)
        self.assertEqual(args[args.index("-S") + 1], "none")
        self.assertIn("ControlMaster=no", args)


if __name__ == "__main__":
    unittest.main()
