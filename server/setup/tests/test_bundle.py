"""Audit the actual generated tar/DEB without installing a package.

Run tools/build.py first. Set HOTSTONE_TEST_DIST to another build output directory
to audit it. All archive extraction and corruption checks use temporary copies.
Rollback hashes below were measured from the unmodified website r8 baseline,
not from the newly assembled vendor directory. The private repaired native
package has a distinct version and is checked separately.
"""
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
VERSION = "0.1.0~preview.12-5"
NATIVE_VERSION = "0.12.0~beta.3+hotstone.3-1"
NATIVE_NAME = f"libsshhs-server1_{NATIVE_VERSION}_amd64.deb"
NATIVE_SHA256 = "a1ddbe438e69c8cc350625902be2028132c931ea2ffac3c23b2ecbc68f52044f"
BASELINE_NATIVE_NAME = "libsshhs-server1_0.12.0~beta.3-1_amd64.deb"
BASELINE_HASHES = {
    "hotstone-login_0.1.0~preview.12-4_amd64.deb": "92c6c397e3a458f048f56653c877f3497999f5a3201e5090790ad958a9ec05ca",
    "hotstone-login_0.1.0~preview.12-3_amd64.deb": "506b2c52ba1cc5db9680cd3f51e2de69a28e3c03e05cf73d150cb05f742aa5d2",
    "libsshhs-server1_0.12.0~beta.3+hotstone.2-1_amd64.deb": "9dc47559c0052c905ed6a51a45bb80537ef8f9650c5114b57730c74ddec7bbdb",
    "hotstone-login_0.1.0~preview.12-2_amd64.deb": "813877d074541890cc392c6addd408cb01ff88e8fb0742c03623727d6e69c47a",
    "hotstone-login_0.1.0~preview.12-1_amd64.deb": "b7386352eba77bc167d46e9f8d805abe7e5b6a08d3db6e77189b292a83557e55",
    "hotstone-login_0.1.0~preview.11-3_amd64.deb": "2538f568a76c5100d5a3bb35c42d850b12a8798e1be966e3ee55bab28f149225",
    "hotstone-login_0.1.0~preview.11-2_amd64.deb": "48ef69c1d83a56f25fd397f6f28accec26a79423aacd5b360ddd31ec4dc6c630",
    "hotstone-login_0.1.0~preview.11-1_amd64.deb": "2ed0bc8981cf6f4ec8aa14cef59de8d5db5d82aa6529fb932831ddbacea5a79b",
    "hotstone-login_0.1.0~preview.10-1_amd64.deb": "3d4d2e82aaea367c4f699bcedcf2624702010e49a983effb2344c30121205cff",
    "hotstone-login_0.1.0~preview.9-1_amd64.deb": "81a85b97a58c7438b462083c7db3f04884cc9a8901f7405c5912fbc497c248a0",
    "hotstone-login_0.1.0~preview.8-1_amd64.deb": "7f6a8f0720fae439d6735c4bce80d91c96cbacbc3acbdfdf82b243d6581aa0dd",
    "hotstone-login_0.1.0~preview.7-1_amd64.deb": "1df3a9bc62548d8bcf786487275b59ea78dbf419aa0858472613e8d24a57d6c2",
    "hotstone-login_0.1.0~preview.6-1_amd64.deb": "c2caf6748fb70f7a230afb1b5b42adc2fa89fec21e8cd6ba2ba4021261fda6d6",
    "hotstone-login_0.1.0~preview.5-1_amd64.deb": "cc54c4fa65bc6f0d4413c092b6be1a4b2bd6593a566f70ea1d0e9e7b0e3e6263",
    "libsshhs-server1_0.12.0~beta.3+hotstone.1-1_amd64.deb": "00a50f401d689f7fdadea95f2b950985efe76812efbd90e0924659d2bb520a67",
    "hotstone-login_0.1.0~preview.4-1_amd64.deb": "8cfd86e1677840e8e3e7f1d647965c449292619ec3a9f513cb2fe8e059ce40a9",
    BASELINE_NATIVE_NAME: "fc0be1155a9636a6c39e0cf6af84088591ab4882b71760ad7f32bbbeb290d2d8",
    "hotstone-login_0.1.0~preview.1-1_amd64.deb": "4b88beeac63ea552b9b576cc294ecd0dd788334d6f43ff91f5e941b51623c969",
    "hotstone-login_0.1.0~preview.1-2_amd64.deb": "f9f50dddc1e6828c8d52a4ee6cd8d940e88706d8a13405a78528464ba82a74e2",
    "hotstone-login_0.1.0~preview.1-3_amd64.deb": "039a3823a62b3567f06c2cad620f68b56cdf0bf4214c5ceae74d4594a7ea4ae0",
    "hotstone-login_0.1.0~preview.1-4_amd64.deb": "2ad03a6170ad78fc6ad0364946c9d6678c27185a151316f45a1039bc6477271d",
    "hotstone-login_0.1.0~preview.1-5_amd64.deb": "e4f05fe4b643ddffaaf68e0dabba6715b0e3a8d2a5f6be3bc2dc427c6c39f615",
    "hotstone-login_0.1.0~preview.1-6_amd64.deb": "018036d803e32a60a78f7d4aaea1dee93272f6e01be5a4d74c6a9e4b2405a9bf",
    "hotstone-login_0.1.0~preview.1-7_amd64.deb": "fcb3feee829d5da25977278acb35706c628da7bbc0b1ca887f84024cdffd6b60",
    "hotstone-login_0.1.0~preview.1-8_amd64.deb": "a580feb4dcdf0a41b3e9f3196826be9690024f31de9d1f10e8d8f6f191160626",
    "hotstone-login_0.1.0~preview.3-1_amd64.deb": "edccd025068d76fc91ec889e3617b669910b6d89e205539303d8d469b70d9b3d",
    "hotstone-login_0.1.0~preview.2-1_amd64.deb": "1dd2378d320bd54cb59b4c047f1453cf19a7b7784a4df1fc9ad72c1d36fea889",
}


def digest(path, algorithm="sha256"):
    return hashlib.new(algorithm, Path(path).read_bytes()).hexdigest()


def safe_members(archive):
    """Check all paths before extracting anything, including directory entries."""
    members = archive.getmembers()
    names = set()
    for member in members:
        path = PurePosixPath(member.name)
        if path.is_absolute() or ".." in path.parts or member.name in names:
            raise AssertionError("Unsafe or duplicate archive path: " + member.name)
        if not (member.isdir() or member.isfile()):
            raise AssertionError("Unexpected archive link/device: " + member.name)
        names.add(member.name)
    return members


@unittest.skipUnless(shutil.which("dpkg-deb"), "dpkg-deb is required to audit the built package")
class BundleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dist = Path(os.environ.get("HOTSTONE_TEST_DIST", str(ROOT / "dist")))
        result_path = cls.dist / "build-result.json"
        if not result_path.exists():
            raise unittest.SkipTest("No built artifact yet: run tools/build.py before the bundle audit")
        cls.result = json.loads(result_path.read_text())
        cls.archive = cls.dist / Path(cls.result["archive"]).name
        if not cls.archive.is_file():
            raise AssertionError("Build result exists but its archive is missing")
        cls.temp = tempfile.TemporaryDirectory(prefix="hotstone-bundle-audit-")
        cls.addClassCleanup(cls.temp.cleanup)
        cls.work = Path(cls.temp.name)
        with tarfile.open(cls.archive, "r:gz") as archive:
            cls.members = safe_members(archive)
            for member in cls.members:
                target = cls.work / member.name
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                else:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(archive.extractfile(member).read())
                    target.chmod(member.mode)
        cls.bundle = cls.work / Path(cls.result["bundle"]).name
        cls.app = cls.bundle / f"hotstone-login_{VERSION}_amd64.deb"
        cls.package = cls.work / "unpacked-package"
        subprocess.run(["dpkg-deb", "-x", str(cls.app), str(cls.package)], check=True, capture_output=True)
        data = subprocess.check_output(["dpkg-deb", "--fsys-tarfile", str(cls.app)])
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
            cls.data_members = safe_members(archive)
            cls.package_files = {member.name.removeprefix("./"): archive.extractfile(member).read()
                                 for member in cls.data_members if member.isfile()}
        data = subprocess.check_output(["dpkg-deb", "--ctrl-tarfile", str(cls.app)])
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
            cls.control_members = safe_members(archive)
            cls.control_files = {member.name.removeprefix("./"): archive.extractfile(member).read()
                                 for member in cls.control_members if member.isfile()}

    def parse_manifest(self, filename, algorithm):
        entries = {}
        length = hashlib.new(algorithm).digest_size * 2
        for line in (self.bundle / filename).read_text().splitlines():
            match = re.fullmatch(r"([0-9a-f]{" + str(length) + r"})  (.+)", line)
            self.assertIsNotNone(match, line)
            value, name = match.groups()
            self.assertNotIn(name, entries)
            path = PurePosixPath(name)
            self.assertFalse(path.is_absolute())
            self.assertNotIn("..", path.parts)
            entries[name] = value
        return entries

    def test_setup_instructions_and_linux_prompt_in_both_readmes(self):
        manual = (self.bundle / "README.md").read_text(encoding="utf-8")
        installed = self.package / "usr/share/doc/hotstone-login/README.md"
        self.assertEqual(installed.read_text(encoding="utf-8"), manual)
        for heading in ("# HotStone Setup for Debian 13", "## Start in Window A on the server",
                        "## Read the window labels", "## Follow the nine screens"):
            self.assertEqual(manual.count(heading), 1, heading)
        labels = manual.split("## Read the window labels")[1].split("## Follow the nine screens")[0]
        self.assertIn("`thomo@server:~$`", labels)
        self.assertIn("[B | Linux]", labels)
        self.assertIn("[B | PowerShell]", labels)

    def test_setup_messages_are_independent_of_the_ssh_client(self):
        import ast
        source = self.package / "usr/lib/hotstone-login"
        pages = [self.bundle / "select-language.py", self.bundle / "ui/setup_ui.py",
                 *source.glob("setup_*.py"), source / "installer.py"]
        forbidden = r"(?i)\bputty\b|right.click|release the mouse|click the title bar"
        for page in pages:
            # The lowercase TERM identifier in setup_ui remains valid for layout detection.
            literals = [item.value for item in ast.walk(ast.parse(page.read_text(encoding="utf-8")))
                        if isinstance(item, ast.Constant) and isinstance(item.value, str) and item.value != "putty"]
            self.assertNotRegex("\n".join(literals), forbidden, page.name)
        for path in [self.bundle / "README.md", self.bundle / "install.sh",
                     self.bundle / "client/windows/windows-session-12-2.txt"]:
            self.assertNotRegex(path.read_text(encoding="utf-8"), forbidden, path.name)

    def test_build_result_names_versions_hashes_and_unsigned_preview_status(self):
        self.assertEqual(self.result["version"], VERSION)
        self.assertEqual(self.result["native_version"], NATIVE_VERSION)
        self.assertEqual(digest(self.archive), self.result["tar_sha256"])
        self.assertEqual(digest(self.app), self.result["deb_sha256"])
        self.assertIs(self.result["signed"], False)
        self.assertIn("pinned Windows helper", self.result["publication"])
        self.assertIn("separate from APT", self.result["publication"])

    def test_tar_owner_modes_and_reproducible_timestamps(self):
        for member in self.members:
            with self.subTest(path=member.name):
                self.assertEqual((member.uid, member.gid), (0, 0))
                self.assertEqual((member.uname, member.gname), ("root", "root"))
                self.assertEqual(member.mtime, self.result["source_date_epoch"])
                expected = 0o755 if member.isdir() or member.name.endswith(".sh") else 0o644
                self.assertEqual(member.mode, expected)
                self.assertEqual(member.mode & 0o6022, 0)  # No setuid/setgid or group/world writes.

    def test_new_deb_has_root_ownership_and_safe_data_and_control_modes(self):
        for member in [*self.data_members, *self.control_members]:
            with self.subTest(path=member.name):
                self.assertEqual((member.uid, member.gid), (0, 0))
                self.assertEqual(member.mode & 0o6022, 0)
                if member.isfile():
                    normalized = member.name.removeprefix("./")
                    is_command = normalized.startswith("usr/bin/") or normalized in ("preinst", "postinst", "prerm", "postrm", "usr/lib/hotstone-login/hotstone-package-guard")
                    self.assertEqual(member.mode, 0o755 if is_command else 0o644)

    def test_control_fields_dependencies_and_package_documentation(self):
        control = subprocess.check_output(["dpkg-deb", "-f", str(self.app)], text=True)
        fields = dict(line.split(": ", 1) for line in control.splitlines() if ": " in line and not line.startswith(" "))
        self.assertEqual(fields["Package"], "hotstone-login")
        self.assertEqual(fields["Version"], VERSION)
        self.assertEqual(fields["Architecture"], "amd64")
        self.assertEqual(fields["Pre-Depends"], "python3 (>= 3.11)")
        for dependency in (f"libsshhs-server1 (= {NATIVE_VERSION})", "python3-cryptography",
                           "systemd", "openssh-client", "passwd", "sudo", "util-linux", "libpam0g",
                           "libpam-modules", "libpam-runtime", "libpam-systemd", "libpam-lastlog2", "libpam-wtmpdb", "wtmpdb", "libseccomp2"):
            self.assertIn(dependency, fields["Depends"])
        for name in ("README.md", "CHANGELOG.md", "PROVENANCE.json", "copyright"):
            self.assertIn("usr/share/doc/hotstone-login/" + name, self.package_files)

    def test_privsep_units_identity_and_pam_policy_are_packaged(self):
        service = self.package_files["usr/lib/systemd/system/hotstone-login.service"].decode()
        listener = self.package_files["usr/lib/systemd/system/hotstone-login.socket"].decode()
        retired = self.package_files["usr/lib/systemd/system/hotstone-login@.service"].decode()
        self.assertIn("User=root\n", service)
        self.assertIn("/usr/lib/hotstone-login/login_server.py", service)
        self.assertIn("--managed-listener", service)
        self.assertIn("OOMPolicy=continue\n", service)
        self.assertIn("ExecReload=/bin/kill -HUP $MAINPID\n", service)
        self.assertIn("Accept=no\n", listener)
        self.assertIn("Service=hotstone-login.service\n", listener)
        self.assertNotIn('[Install]', listener)
        self.assertIn("User=hotstone-transport\n", retired)
        self.assertIn("ExecStart=/usr/bin/false\n", retired)
        identity = self.package_files["usr/lib/sysusers.d/hotstone-login.conf"].decode()
        self.assertIn("u hotstone-transport ", identity)
        self.assertIn("/nonexistent /usr/sbin/nologin", identity)
        pam = self.package_files["etc/pam.d/hotstone-login"].decode()
        for component in ("pam_nologin.so", "pam_access.so", "common-account", "pam_loginuid.so",
                          "pam_limits.so", "common-session", "pam_lastlog2.so"):
            self.assertIn(component, pam)
        self.assertIn("/etc/pam.d/hotstone-login", self.control_files["conffiles"].decode().splitlines())
        self.assertRegex(pam, r'(?m)^auth\s+required\s+pam_deny\.so\s*$')
        self.assertNotIn('pam_permit.so', pam)
        self.assertIn('/etc/dpkg/dpkg.cfg.d/20-hotstone-handover', self.control_files['conffiles'].decode().splitlines())
        self.assertIn('etc/dpkg/dpkg.cfg.d/20-hotstone-handover', self.package_files)
        for name in ("preinst", "postinst", "prerm", "postrm"):
            self.assertIn(name, self.control_files)

    def test_complete_sha256_and_sha512_cover_every_distributed_file(self):
        files = {path.relative_to(self.bundle).as_posix() for path in self.bundle.rglob("*")
                 if path.is_file() and path.name not in ("SHA256SUMS", "SHA512SUMS")}
        for filename, algorithm in (("SHA256SUMS", "sha256"), ("SHA512SUMS", "sha512")):
            entries = self.parse_manifest(filename, algorithm)
            self.assertEqual(set(entries), files)
            for name, value in entries.items():
                with self.subTest(algorithm=algorithm, file=name):
                    self.assertEqual(digest(self.bundle / name, algorithm), value)
            self.assertIn("install.sh", entries)
            self.assertIn("select-language.py", entries)
            self.assertIn("ui/setup_ui.py", entries)
            self.assertIn("ui/setup_i18n.py", entries)
            self.assertIn(self.app.name, entries)
            self.assertIn(NATIVE_NAME, entries)
            self.assertIn("rollback/" + BASELINE_NATIVE_NAME, entries)
            for revision in range(1, 9):
                self.assertIn(f"rollback/hotstone-login_0.1.0~preview.1-{revision}_amd64.deb", entries)

    def test_all_recorded_rollback_debs_are_byte_identical(self):
        rollback = list((self.bundle / "rollback").glob("*.deb"))
        self.assertEqual(len(rollback), len(BASELINE_HASHES))
        self.assertEqual({p.name for p in rollback}, set(BASELINE_HASHES))
        for name, expected in BASELINE_HASHES.items():
            path = self.bundle / "rollback" / name
            with self.subTest(file=name):
                self.assertEqual(digest(path), expected)
                vendor = ROOT / "vendor/rollback" / name
                self.assertEqual(digest(vendor), expected)
        self.assertFalse((self.bundle / BASELINE_NATIVE_NAME).exists())

    def test_private_native_is_distinct_version_and_matches_recorded_hash(self):
        native = self.bundle / NATIVE_NAME
        self.assertEqual(self.result["native_sha256"], NATIVE_SHA256)
        self.assertEqual(digest(native), self.result["native_sha256"])
        self.assertEqual(digest(ROOT / "vendor" / NATIVE_NAME), self.result["native_sha256"])
        self.assertNotEqual(digest(native), BASELINE_HASHES[BASELINE_NATIVE_NAME])
        control = subprocess.check_output(["dpkg-deb", "-f", str(native)], text=True)
        fields = dict(line.split(": ", 1) for line in control.splitlines() if ": " in line and not line.startswith(" "))
        self.assertEqual(fields["Package"], "libsshhs-server1")
        self.assertEqual(fields["Version"], NATIVE_VERSION)
        self.assertEqual(fields["Architecture"], "amd64")

    def test_embedded_bootstrap_hashes_cover_every_deb(self):
        script = (self.bundle / "install.sh").read_text()
        match = re.search(r"done <<'PACKAGES'\n(.*?)\nPACKAGES", script, re.S)
        self.assertIsNotNone(match)
        self.assertNotIn("@PACKAGE_HASHES@", script)
        entries = dict((line.split("  ", 1)[1], line.split("  ", 1)[0]) for line in match[1].splitlines())
        expected = {path.relative_to(self.bundle).as_posix() for path in self.bundle.rglob("*.deb")}
        self.assertEqual(set(entries), expected)
        for name, value in entries.items():
            self.assertEqual(digest(self.bundle / name), value)

    def test_debian_md5sums_cover_all_packaged_files(self):
        entries = {}
        for line in self.control_files["md5sums"].decode().splitlines():
            value, name = line.split("  ", 1)
            entries[name] = value
        self.assertEqual(set(entries), set(self.package_files))
        for name, value in entries.items():
            self.assertEqual(hashlib.md5(self.package_files[name]).hexdigest(), value)

    def test_packaged_python_modules_import_without_root_or_side_effects(self):
        interpreter = "/usr/bin/python3" if Path("/usr/bin/python3").exists() else sys.executable
        source = self.package / "usr/lib/hotstone-login"
        modules = ["setup_config", "setup_i18n", "setup_ui", "setup_guidance", "setup_detection",
                   "setup_users", "setup_runtime", "setup_wizard", "setup_switch", "installer",
                   "login_server", "transport_worker", "transport_sandbox", "session_runner",
                   "pam_session", "server_keys", "auth_guard", "admission", "broker_protocol",
                   "session_evidence", "setup_recovery", "setup_recovery_package", "listener_runtime",
                   "setup_service", "setup_production_probe", "setup_package_guard", "setup_access", "pam_policy", "preauth", "runtime_identity"]
        code = ("import importlib,sys\nsys.path.insert(0,sys.argv[1])\n"
                "for name in sys.argv[2:]: importlib.import_module(name)\nprint('package-imports-ok')\n")
        result = subprocess.run([interpreter, "-I", "-B", "-c", code, str(source), *modules],
                                capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "package-imports-ok")
        self.assertFalse(any(self.package.rglob("*.pyc")))

    def test_all_sh_scripts_have_valid_posix_syntax(self):
        scripts = list(self.bundle.rglob("*.sh"))
        self.assertTrue(scripts)
        for script in scripts:
            with self.subTest(file=script.relative_to(self.bundle)):
                result = subprocess.run(["sh", "-n", str(script)], capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_packaged_windows_verifier_is_online_without_setup_prompts(self):
        module = self.package / "usr/lib/hotstone-login/installer.py"
        code = subprocess.check_output([sys.executable, "-I", "-B", str(module), "--windows-verifier"],
                                       text=True, timeout=10)
        helper = self.bundle / "client/windows/windows-session-12-2.txt"
        self.assertIn("https://docs.libsshhs.org/guides/hotstone/" + helper.name, code)
        self.assertIn(digest(helper).upper(), code)
        self.assertIn("GetByteArrayAsync", code)
        self.assertNotIn("Full path", code)
        self.assertNotIn("Type READY", code)
        self.assertNotIn("In A type R", code)
        self.assertLess(code.index("-cne $pin"), code.index("-cne 'LOAD'"))
        self.assertLess(code.index("-cne 'LOAD'"), code.index("::Create($s)"))

    def test_client_helpers_match_the_packaged_generator_in_both_languages(self):
        source = self.package / "usr/lib/hotstone-login"
        code = ("import json,sys\nsys.path.insert(0,sys.argv[1])\n"
                "from setup_guidance import key_script\nfrom setup_i18n import set_language\n"
                "from setup_windows import session_source\n"
                "result={'client/windows/windows-session-12-2.txt':session_source()}\nfor platform in ('linux','macos'):\n"
                " for language in ('de','en'):\n  set_language(language)\n"
                "  for create in (True,False):\n"
                "   suffix='.sh'\n"
                "   name=('create-key-' if create else 'existing-key-')+language+suffix\n"
                "   result['client/'+platform+'/'+name]=key_script(platform,create)+'\\n'\n"
                "print(json.dumps(result))\n")
        output = subprocess.check_output([sys.executable, "-I", "-B", "-c", code, str(source)], text=True)
        generated = json.loads(output)
        self.assertEqual(len(generated), 9)
        self.assertEqual({p.relative_to(self.bundle).as_posix() for p in (self.bundle / "client").rglob("*") if p.is_file()},
                         set(generated))
        for name, script in generated.items():
            data = (self.bundle / name).read_bytes()
            with self.subTest(file=name):
                if name.endswith(".txt"):
                    self.assertEqual(data.decode("ascii"), script)
                    self.assertIn("function Connect-HotStone", script)
                else:
                    self.assertEqual(data.decode("utf-8"), "#!/bin/sh\n" + script)
        self.assertFalse((self.bundle / "client-key.ps1").exists())
        self.assertFalse((self.bundle / "client-key.sh").exists())

    def test_bundled_language_selector_separates_ui_and_machine_output(self):
        for answer, expected in (("1\n", "de"), ("2\n", "en"), ("9\n1\n", "de")):
            with self.subTest(answer=answer):
                result = subprocess.run([sys.executable, "-I", "-B", str(self.bundle / "select-language.py"), "--plain"],
                                        input=answer, text=True, capture_output=True, timeout=5)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), expected)
                self.assertIn("Language", result.stderr)
        cancelled = subprocess.run([sys.executable, "-I", "-B", str(self.bundle / "select-language.py"), "--plain"],
                                   input="", text=True, capture_output=True, timeout=5)
        self.assertEqual(cancelled.returncode, 130)
        self.assertEqual(cancelled.stdout, "")

    def bootstrap(self, path, *args):
        if os.geteuid() == 0:
            self.skipTest("Bootstrap early-exit smoke checks are intentionally run only without root")
        return subprocess.run(["sh", str(path), *args], stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, timeout=10)

    def test_bootstrap_help_and_invalid_language_exit_before_preparation(self):
        script = self.bundle / "install.sh"
        help_result = self.bootstrap(script, "--help")
        self.assertEqual(help_result.returncode, 0, help_result.stderr)
        self.assertIn("Preview 12-5", help_result.stdout)
        for args in (("--lang", "fr"), ("--lang=xx",), ("--lang",)):
            with self.subTest(args=args):
                result = self.bootstrap(script, *args)
                self.assertEqual(result.returncode, 2)
                self.assertNotIn("requires root", result.stdout + result.stderr)
                self.assertNotIn("Server vorbereiten", result.stdout + result.stderr)
                self.assertNotIn("Starting setup", result.stdout + result.stderr)

    def test_tampered_bundle_aborts_before_executing_ui_or_requesting_root(self):
        with tempfile.TemporaryDirectory(prefix="hotstone-tamper-test-") as temp:
            bundle = Path(temp, "bundle")
            shutil.copytree(self.bundle, bundle)
            marker = Path(temp, "unexpected-ui-execution")
            (bundle / "select-language.py").write_text("from pathlib import Path\n"
                                                       + f"Path({str(marker)!r}).touch()\nprint('en')\n")
            result = self.bootstrap(bundle / "install.sh")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Integrity check failed", result.stdout + result.stderr)
            self.assertNotIn("requires root", result.stdout + result.stderr)
            self.assertNotIn("root-Rechte", result.stdout + result.stderr)
            self.assertFalse(marker.exists())

    def test_missing_manifest_aborts_before_requesting_root(self):
        with tempfile.TemporaryDirectory(prefix="hotstone-manifest-test-") as temp:
            script = Path(temp, "install.sh")
            script.write_bytes((self.bundle / "install.sh").read_bytes())
            result = self.bootstrap(script)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Integrity check failed", result.stdout + result.stderr)
            self.assertNotIn("requires root", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
