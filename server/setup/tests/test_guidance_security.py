"""Focused regression cases for the verified setup/client audit findings.

No privileged operation runs here. Bootstrap ownership checks use a stat
fixture; filesystem operations stay inside temporary directories. OpenSSH key
generation/decryption and shell execution are real and unprivileged.
"""
import fcntl
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

import test_platform as platform_cases
from setup_guidance import canonical_host_key, connection_script, key_script

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(shutil.which("ssh-keygen"), "OpenSSH client required")
class PinnedConnectionAndSecretTests(unittest.TestCase):
    def setUp(self):
        self.fixture = platform_cases.LocalKeyExecutionTests("test_generation_outputs_only_public_key_and_private_permissions")
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)

    def test_new_passphrase_rejects_eleven_unicode_characters_and_encrypts_with_twelve(self):
        secret = "🔐" * 12
        result = self.fixture.execute(key_script("linux", True), passphrases=["🔐" * 11, "🔐" * 11, secret, secret])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("12 to 128 characters", result.stdout)
        self.assertNotIn(secret, result.stdout)
        self.assertNotIn("🔐" * 11, result.stdout)
        rejected = subprocess.run([self.fixture.real_keygen, "-y", "-f", str(self.fixture.key)],
                                  input=b"incorrect\n", capture_output=True, start_new_session=True, timeout=5,
                                  env={**os.environ, "SSH_ASKPASS_REQUIRE": "never"})
        self.assertNotEqual(rejected.returncode, 0)
        unlocked = subprocess.run([self.fixture.real_keygen, "-y", "-f", str(self.fixture.key)],
                                  input=(secret + "\n").encode(), capture_output=True, start_new_session=True, timeout=5,
                                  env={**os.environ, "SSH_ASKPASS_REQUIRE": "never"})
        self.assertEqual(unlocked.returncode, 0)
        self.assertTrue(unlocked.stdout.startswith(b"ssh-ed25519 "))

    def test_no_terminal_cannot_silently_create_an_unprotected_key(self):
        result = subprocess.run(["sh", "-c", key_script("linux", True)], input=b"", capture_output=True,
                                start_new_session=True, env=self.fixture.env, timeout=5)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.fixture.key.exists())

    def test_native_client_ignoring_the_passphrase_cannot_publish_an_unprotected_key(self):
        self.fixture.executable("ssh-keygen", "#!/usr/bin/env python3\nimport os,sys\n"
            "args=sys.argv[1:]\n"
            "if '-t' in args: args += ['-N','']\n"
            f"os.execv({self.fixture.real_keygen!r},[{self.fixture.real_keygen!r}]+args)\n")
        result = self.fixture.execute(key_script("linux", True))
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertFalse(self.fixture.key.exists())
        self.assertFalse(Path(str(self.fixture.key) + ".pub").exists())
        self.assertEqual(list((self.fixture.home / ".ssh").glob(".hotstone-keygen.*")), [])
        self.assertNotIn("Public key copied", result.stdout)

    def test_publication_collisions_preserve_newly_appeared_files_and_directories(self):
        # Simulate another local process using the final name after the first
        # collision check but before key generation has finished.
        for kind in ("private", "public", "directory"):
            with self.subTest(kind=kind):
                candidate = self.fixture.home / ".ssh" / ("race-" + kind)
                collision = Path(str(candidate) + ".pub") if kind == "public" else candidate
                self.fixture.executable("ssh-keygen", "#!/usr/bin/env python3\nimport os,sys,subprocess\nfrom pathlib import Path\n"
                    "args=sys.argv[1:]\n"
                    "if '-t' in args:\n"
                    f" code=subprocess.call([{self.fixture.real_keygen!r}]+args)\n"
                    " if code: sys.exit(code)\n"
                    f" target=Path({str(collision)!r})\n"
                    + (" target.mkdir()\n target.joinpath('keep').write_text('unchanged')\n" if kind == "directory" else " target.write_text('unchanged')\n")
                    + " sys.exit(0)\n"
                    f"os.execv({self.fixture.real_keygen!r},[{self.fixture.real_keygen!r}]+args)\n")
                result = self.fixture.execute(key_script("linux", True, "race-" + kind))
                self.assertNotEqual(result.returncode, 0, result.stdout)
                if kind == "directory":
                    self.assertEqual(list(collision.iterdir()), [collision / "keep"])
                    self.assertEqual((collision / "keep").read_text(), "unchanged")
                else:
                    self.assertEqual(collision.read_text(), "unchanged")
                self.assertFalse(candidate.exists() and kind == "public")
                self.assertEqual(list((self.fixture.home / ".ssh").glob(".hotstone-keygen.*")), [])

    def test_inherited_export_flags_cannot_send_passphrases_to_child_environments(self):
        self.fixture.executable("ssh-keygen", "#!/usr/bin/env python3\nimport os,sys\n"
            f"assert {self.fixture.passphrase!r} not in os.environ.values()\n"
            "assert 'hotstone_passphrase' not in os.environ\nassert 'hotstone_repeat' not in os.environ\n"
            f"os.execv({self.fixture.real_keygen!r},[{self.fixture.real_keygen!r}]+sys.argv[1:])\n")
        result = self.fixture.execute(key_script("linux", True), extra_env={"hotstone_passphrase": "previous", "hotstone_repeat": "previous"})
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertNotIn(self.fixture.passphrase, result.stdout)

    def test_host_key_is_mandatory_and_comment_cannot_inject_commands(self):
        for value in ("", "ssh-rsa AAAA", "not-a-key", platform_cases.HOST_PUBLIC + "\nsecond-line"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                connection_script(platform_cases.example(), host_public=value)
        self.assertEqual(canonical_host_key(platform_cases.HOST_PUBLIC + " $(touch unexpected)"), platform_cases.HOST_PUBLIC)
        for terminal in ("windows", "linux", "macos"):
            block = connection_script(platform_cases.example(terminal=terminal), host_public=platform_cases.HOST_PUBLIC)
            self.assertIn("StrictHostKeyChecking=yes", block)
            self.assertIn("HostKeyAlgorithms=ssh-ed25519", block)
            self.assertIn("KnownHostsCommand=none", block)
            self.assertIn("IgnoreUnknown=KnownHostsCommand", block)
            self.assertLess(block.index("IgnoreUnknown=KnownHostsCommand"), block.index("KnownHostsCommand=none"))
            self.assertNotIn("IgnoreUnknown=*", block)
            self.assertIn("VerifyHostKeyDNS=no", block)
            self.assertNotIn("StrictHostKeyChecking=ask", block)
            self.assertNotIn("ExecutionPolicy Bypass", block)

    @unittest.skipUnless(shutil.which('ssh'), 'OpenSSH option parser required')
    def test_ignore_unknown_is_narrow_and_must_precede_the_unknown_option(self):
        # Exercise the real local option parser, without DNS or a connection.
        # This is not a claim that an older Windows/macOS binary ran here.
        base = [shutil.which('ssh'), '-F', '/dev/null', '-G']
        option = 'HotStoneCompatibilityFixture'
        accepted = subprocess.run(base + ['-o', 'IgnoreUnknown=' + option,
            '-o', option + '=none', '127.0.0.1'], capture_output=True, timeout=5)
        self.assertEqual(accepted.returncode, 0, accepted.stderr)
        too_late = subprocess.run(base + ['-o', option + '=none',
            '-o', 'IgnoreUnknown=' + option, '127.0.0.1'], capture_output=True, timeout=5)
        self.assertNotEqual(too_late.returncode, 0)
        unrelated = subprocess.run(base + ['-o', 'IgnoreUnknown=KnownHostsCommand',
            '-o', option + '=none', '127.0.0.1'], capture_output=True, timeout=5)
        self.assertNotEqual(unrelated.returncode, 0)

    def test_windows_new_key_policy_is_checked_before_publication(self):
        block = key_script("windows", True)
        for required in ("Read-Host", "-AsSecureString", "UTF32Encoding", "$HotStoneLength -ge 12",
                         "CreateNoWindow = $true", "RedirectStandardInput = $true",
                         "SSH_ASKPASS_REQUIRE", "-InputText", "ZeroFreeBSTR", "SetAccessRuleProtection",
                         "@('-y', '-P', '', '-f', $HotStoneStaged)"):
            self.assertIn(required, block)
        self.assertLess(block.index("$HotStoneUnlock.ExitCode -ne 0"), block.index("[IO.File]::Move($HotStoneStaged, $HotStoneKey)"))
        self.assertLess(block.index("$HotStoneEmpty.ExitCode -eq 0"), block.index("[IO.File]::Move($HotStoneStaged, $HotStoneKey)"))
        self.assertNotRegex(block, r"-N(?:\s|['\",])")
        self.assertNotIn("ExecutionPolicy", block)
        self.assertNotIn("EnvironmentVariables['PASSWORD']", block)
        existing = key_script("windows", False)
        self.assertNotIn("$HotStoneLength", existing)
        self.assertIn("-y -f $HotStoneKey", existing)

    def test_private_pin_is_used_and_removed_after_success_or_failure(self):
        self.fixture.generate()
        marker = self.fixture.root / "pin-inspection.json"
        self.fixture.executable("ssh", "#!/usr/bin/env python3\nimport json,os,stat,sys\nfrom pathlib import Path\n"
            "option=next(a for a in sys.argv[1:] if a.startswith('UserKnownHostsFile='))\n"
            "p=Path(option.split('=',1)[1].strip(chr(34)))\n"
            "data={'arguments':sys.argv[1:],'path':str(p),'content':p.read_text(),"
            "'file_mode':stat.S_IMODE(p.stat().st_mode),'directory_mode':stat.S_IMODE(p.parent.stat().st_mode)}\n"
            f"Path({str(marker)!r}).write_text(json.dumps(data))\n"
            "sys.exit(int(os.environ.get('HOTSTONE_TEST_SSH_EXIT','0')))\n")
        for code in (0, 7):
            with self.subTest(ssh_exit=code):
                result = self.fixture.execute(connection_script(platform_cases.example(terminal="linux"),
                    host_public=platform_cases.HOST_PUBLIC), "\n", {"HOTSTONE_TEST_SSH_EXIT": str(code)})
                self.assertEqual(result.returncode == 0, code == 0)
                inspected = json.loads(marker.read_text())
                self.assertEqual(inspected["content"], "hotstone-setup-pin " + platform_cases.HOST_PUBLIC + "\n")
                self.assertEqual(inspected["file_mode"], 0o600)
                self.assertEqual(inspected["directory_mode"], 0o700)
                self.assertFalse(Path(inspected["path"]).exists())
                self.assertFalse(Path(inspected["path"]).parent.exists())


@unittest.skipUnless(shutil.which("flock") and shutil.which("stat"), "Debian shell utilities required")
class BootstrapSecurityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="hotstone-bootstrap-security-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.stagebase = self.root / "staging"
        self.stagebase.mkdir(mode=0o711)
        actual_stat = shutil.which("stat")
        self.executable("stat", "#!/usr/bin/env python3\nimport os,sys\n"
            "if len(sys.argv)>2 and sys.argv[1:3]==['-c','%u']: print(0);sys.exit(0)\n"
            f"os.execv({actual_stat!r},[{actual_stat!r}]+sys.argv[1:])\n")
        script = (ROOT / "scripts/install.sh").read_text()
        start = script.index("stagebase=")
        end = script.index('mkdir "$stage/rollback"', start)
        self.stage_code = script[start:end].replace("stagebase=/var/lib/hotstone-installer", "stagebase=" + shlex.quote(str(self.stagebase)))
        self.environment = {**os.environ, "PATH": str(self.bin) + ":" + os.environ["PATH"]}

    def executable(self, name, data):
        path = self.bin / name
        path.write_text(data)
        path.chmod(0o700)

    def marked(self, name):
        directory = self.stagebase / name
        directory.mkdir(mode=0o711)
        marker = directory / ".hotstone-stage-v1"
        marker.write_text("HotStone installer staging v1\n")
        marker.chmod(0o600)
        return directory

    def execute_stage(self, suffix=""):
        code = "set -eu\nlang=en\nsay() { printf '%s\\n' \"$2\"; }\n" + self.stage_code + "\n" + suffix
        return subprocess.run(["sh", "-c", code], capture_output=True, text=True, env=self.environment, timeout=5)

    def test_next_start_cleans_only_verified_abandoned_stages(self):
        old = self.marked("stage.known")
        (old / "public-package.deb").write_bytes(b"fixture")
        unknown = self.stagebase / "stage.unmarked"
        unknown.mkdir()
        (unknown / "keep").write_text("not ours")
        writable = self.marked("stage.writable")
        writable.chmod(0o777)
        external = self.root / "external"
        external.mkdir()
        (external / "keep").write_text("never follow")
        (self.stagebase / "stage.linked").symlink_to(external, target_is_directory=True)
        result = self.execute_stage()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(old.exists())
        self.assertTrue((unknown / "keep").exists())
        self.assertTrue(writable.exists())
        self.assertTrue((external / "keep").exists())

    def test_sigkill_stage_is_removed_by_next_start(self):
        result = self.execute_stage('printf "%s\\n" "$stage"; kill -KILL $$')
        self.assertEqual(result.returncode, -9)
        orphan = Path(result.stdout.strip())
        self.assertTrue(orphan.is_dir())
        result = self.execute_stage()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(orphan.exists())

    def test_symlink_lock_and_running_installer_prevent_cleanup(self):
        old = self.marked("stage.keep-until-lock")
        destination = self.root / "unrelated"
        destination.write_text("unchanged")
        lock = self.stagebase / "installer.lock"
        lock.symlink_to(destination)
        self.assertNotEqual(self.execute_stage().returncode, 0)
        self.assertEqual(destination.read_text(), "unchanged")
        self.assertTrue(old.exists())
        lock.unlink()
        with lock.open("w") as stream:
            lock.chmod(0o600)
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assertNotEqual(self.execute_stage().returncode, 0)
            self.assertTrue(old.exists())

    def test_sudo_path_runs_nonexecutable_script_through_sh(self):
        script = (ROOT / "scripts/install.sh").read_text()
        line = next(line.strip() for line in script.splitlines() if line.strip().startswith("exec sudo --"))
        self.executable("sudo", "#!/usr/bin/env python3\nimport os,sys\n"
            "assert sys.argv[1]=='--'\nos.environ['HOTSTONE_TEST_ELEVATED']='1'\n"
            "os.execv(sys.argv[2],sys.argv[2:])\n")
        target = self.root / "installer with spaces.sh"
        target.write_text('if [ "${HOTSTONE_TEST_ELEVATED:-}" = 1 ]; then printf "sh-reexec-ok\\n"; exit 0; fi\n'
                          + "src=" + shlex.quote(str(self.root)) + "\nlang=en\n" + line + "\n")
        target.chmod(0o644)
        result = subprocess.run(["sh", str(target)], capture_output=True, text=True, env=self.environment, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "sh-reexec-ok")

    def test_literal_prerequisites_cover_all_debian_runtime_dependencies(self):
        script = (ROOT / "scripts/install.sh").read_text()
        match = re.search(r"for pkg in (.*?); do", script, re.S)
        self.assertIsNotNone(match)
        prerequisites = set(match[1].replace("\\\n", " ").split())
        control = (ROOT / "packaging/DEBIAN/control").read_text()
        fields = dict(line.split(": ", 1) for line in control.splitlines() if ": " in line and not line.startswith(" "))
        dependencies = fields["Depends"] + ", " + fields["Pre-Depends"]
        for requirement in dependencies.split(","):
            package = requirement.strip().split()[0]
            if package != "libsshhs-server1":
                self.assertIn(package, prerequisites)


if __name__ == "__main__":
    unittest.main()
