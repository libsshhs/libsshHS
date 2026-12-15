"""Read-only process/systemd/package fixtures; no real service changes."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src" / "hotstone-login"))

from setup_detection import detect_ssh
from setup_i18n import set_language
from evidence_fixture import EvidenceFixture


def unit(name, **changes):
    result = {
        "Id": name, "LoadState": "loaded", "ActiveState": "active", "UnitFileState": "enabled",
        "FragmentPath": "/usr/lib/systemd/system/" + name, "DropInPaths": "",
        "ExecStart": "{ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D $SSHD_OPTS ; ignore_errors=no ; }" if name.endswith(".service") else "",
        "Triggers": "ssh.service" if name == "ssh.socket" else "",
        "MainPID": "200" if name == "ssh.service" else "0",
        "ControlGroup": "/system.slice/" + name,
    }
    result.update(changes)
    return result


class Fixture:
    def __init__(self, path):
        self.path = path
        self.units = {"ssh.service": unit("ssh.service"), "ssh.socket": unit("ssh.socket")}
        self.owners = {
            "/usr/sbin/sshd": "openssh-server",
            "/usr/lib/openssh/sshd-session": "openssh-server",
            "/usr/lib/systemd/system/ssh.service": "openssh-server",
            "/usr/lib/systemd/system/ssh.socket": "openssh-server",
        }
        self.calls = []
        self.listing = ""
        self.verify_output = ""
        self.verify_code = 0
        self.client_verify_output = ""
        self.process(300, 299, "/usr/bin/python3", ["python3", "installer.py"])
        self.process(299, 298, "/usr/bin/sudo", ["sudo", "hotstone-login-setup"])
        self.process(298, 297, "/usr/bin/bash", ["-bash"])
        self.process(297, 200, "/usr/lib/openssh/sshd-session", ["sshd-session: alice@pts/0"],
                     "/system.slice/ssh.service")
        self.process(200, 1, "/usr/sbin/sshd", ["sshd: /usr/sbin/sshd -D [listener]"],
                     "/system.slice/ssh.service")
        self.process(1, 0, "/usr/lib/systemd/systemd", ["/sbin/init"])

    def process(self, pid, ppid, exe, args=(), cgroup="/user.slice/user-1000.slice/session-3.scope"):
        path = self.path / str(pid)
        path.mkdir(exist_ok=True)
        (path / "stat").write_text(f"{pid} (a process (name)) S {ppid} 0 0 0 0 0 0\n")
        link = path / "exe"
        if link.is_symlink():
            link.unlink()
        if exe:
            link.symlink_to(exe)
        (path / "cmdline").write_bytes(b"\0".join(arg.encode() for arg in args))
        (path / "cgroup").write_text("0::" + cgroup + "\n")

    def run(self, args, **kwargs):
        self.calls.append(args)
        if args[:2] == ["dpkg-query", "-S"]:
            owner = self.owners.get(args[2])
            return subprocess.CompletedProcess(args, 0 if owner else 1, (f"{owner}: {args[2]}\n" if owner else ""), "")
        if args == ["dpkg", "--verify", "openssh-server"]:
            return subprocess.CompletedProcess(args, self.verify_code, self.verify_output, "")
        if args == ["dpkg", "--verify", "openssh-client"]:
            return subprocess.CompletedProcess(args, 0, self.client_verify_output, "")
        if args[:3] == ["systemctl", "--no-pager", "show"]:
            info = self.units.get(args[3])
            if args[3] == "sshd.service" and "ssh.service" in self.units:
                info = self.units["ssh.service"]  # Standard alias, never a second service.
            if info is None:
                return subprocess.CompletedProcess(args, 0, "Id=" + args[3] + "\nLoadState=not-found\n", "")
            return subprocess.CompletedProcess(args, 0, "\n".join(f"{key}={value}" for key, value in info.items()), "")
        if "list-units" in args:
            return subprocess.CompletedProcess(args, 0, self.listing, "")
        raise AssertionError("Unexpected subprocess: " + repr(args))

    def detect(self, **kwargs):
        return detect_ssh(proc_root=self.path, pid=300, runner=self.run, environ={}, **kwargs)


class DetectionTests(unittest.TestCase):
    def setUp(self):
        set_language("en")
        self.addCleanup(set_language, "en")
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.fixture = Fixture(Path(self.temp.name))

    def services(self, result):
        return {service["name"]: service for service in result["services"]}

    def test_detects_actual_openssh_ancestor_and_deduplicates_alias(self):
        result = self.fixture.detect()
        self.assertEqual(result["session_software"], "OpenSSH")
        self.assertEqual(result["confidence"], "high")
        self.assertEqual(len(result["services"]), 2)
        for service in result["services"]:
            self.assertTrue(service["supported"])
            self.assertTrue(service["active"])
            self.assertTrue(service["enabled"])
            self.assertEqual(service["software"], "OpenSSH")

    def test_no_service_mutations_or_shell_commands(self):
        self.fixture.detect()
        for args in self.fixture.calls:
            if args[0] == "systemctl":
                self.assertTrue("show" in args or "list-units" in args, args)
            elif args[0] == "dpkg-query":
                self.assertEqual(args[:2], ["dpkg-query", "-S"])
            else:
                self.assertEqual(args, ["dpkg", "--verify", "openssh-server"])
            self.assertNotIn("stop", args)
            self.assertNotIn("disable", args)
            self.assertNotIn("start", args)

    def test_installed_openssh_does_not_identify_current_session(self):
        self.fixture.process(298, 1, "/usr/bin/bash", ["-bash"])
        result = self.fixture.detect()
        self.assertEqual(result["session_software"], "unknown")
        self.assertEqual(result["confidence"], "unknown")
        self.assertTrue(self.services(result)["ssh.service"]["supported"])

    def test_ssh_environment_alone_is_not_software_evidence(self):
        self.fixture.process(298, 1, "/usr/bin/bash", ["-bash"])
        result = detect_ssh(proc_root=self.fixture.path, pid=300, runner=self.fixture.run,
                            environ={"SSH_CONNECTION": "192.0.2.1 1234 192.0.2.2 22", "SSH_TTY": "/dev/pts/0"})
        self.assertEqual(result["session_software"], "unknown")

    def test_tmux_or_screen_keeps_attachment_ambiguous(self):
        for multiplexer in ("tmux", "screen"):
            with self.subTest(multiplexer=multiplexer):
                self.fixture.process(298, 297, "/usr/bin/" + multiplexer, [multiplexer])
                result = self.fixture.detect()
                self.assertEqual(result["session_software"], "unknown")
                self.assertEqual(result["confidence"], "unknown")
                self.assertIn("tmux or screen", result["explanation"])

    def test_dropbear_recognized_but_never_supported_for_automatic_shutdown(self):
        self.fixture.process(297, 1, "/usr/sbin/dropbear", ["dropbear"])
        self.fixture.owners["/usr/sbin/dropbear"] = "dropbear-bin"
        self.fixture.units["dropbear.service"] = unit("dropbear.service", ExecStart="{ path=/usr/sbin/dropbear ; }")
        result = self.fixture.detect()
        self.assertEqual(result["session_software"], "Dropbear")
        self.assertEqual(result["confidence"], "high")
        dropbear = self.services(result)["dropbear.service"]
        self.assertEqual(dropbear["software"], "Dropbear")
        self.assertFalse(dropbear["supported"])

    def test_custom_path_or_dropin_cannot_be_automatically_deactivated(self):
        for changes in ({"FragmentPath": "/etc/systemd/system/ssh.service"},
                        {"DropInPaths": "/etc/systemd/system/ssh.service.d/override.conf"},
                        {"ExecStart": "{ path=/opt/custom/sshd ; }"},
                        {"LoadState": "masked"}):
            with self.subTest(changes=changes):
                self.fixture.units["ssh.service"] = unit("ssh.service", **changes)
                services = self.services(self.fixture.detect())
                self.assertFalse(services["ssh.service"]["supported"])
                self.assertFalse(services["ssh.socket"]["supported"])

    def test_package_ownership_required_for_unit_and_executable(self):
        for path in ("/usr/lib/systemd/system/ssh.service", "/usr/sbin/sshd"):
            with self.subTest(path=path):
                original = self.fixture.owners.pop(path)
                services = self.services(self.fixture.detect())
                self.assertFalse(services["ssh.service"]["supported"])
                self.assertFalse(services["ssh.socket"]["supported"])
                self.fixture.owners[path] = original

    def test_in_place_modified_unit_or_executable_is_unsupported(self):
        for path in ("/usr/lib/systemd/system/ssh.service", "/lib/systemd/system/ssh.service", "/usr/sbin/sshd",
                     "/usr/lib/openssh/sshd-auth", "/usr/lib/openssh/sshd-session",
                     "/usr/libexec/openssh/sshd-auth", "/usr/libexec/openssh/sshd-session"):
            with self.subTest(path=path):
                self.fixture.verify_output = "??5??????   " + path + "\n"
                self.assertFalse(self.services(self.fixture.detect())["ssh.service"]["supported"])

    def test_openssh_config_customization_does_not_invalidate_stock_units(self):
        self.fixture.verify_output = "??5?????? c /etc/ssh/sshd_config\n"
        result = self.fixture.detect()
        self.assertTrue(all(service["supported"] for service in result["services"]))
        self.assertEqual(self.fixture.calls.count(["dpkg", "--verify", "openssh-server"]), 1)

    def test_missing_or_unparseable_package_verification_is_unsupported(self):
        for code, output in ((2, ""), (1, ""), (0, "missing /usr/sbin/sshd\n")):
            with self.subTest(code=code, output=output):
                self.fixture.verify_code, self.fixture.verify_output = code, output
                self.assertFalse(any(service["supported"] for service in self.fixture.detect()["services"]))

    def test_custom_socket_target_and_dropin_are_unsupported(self):
        for changes in ({"Triggers": "ssh.service other.service"}, {"Triggers": "other.service"},
                        {"DropInPaths": "/run/systemd/system/ssh.socket.d/override.conf"},
                        {"FragmentPath": "/etc/systemd/system/ssh.socket"}):
            with self.subTest(changes=changes):
                self.fixture.units["ssh.socket"] = unit("ssh.socket", **changes)
                self.assertFalse(self.services(self.fixture.detect())["ssh.socket"]["supported"])

    def test_custom_named_openssh_is_visible_but_unsupported(self):
        self.fixture.units["custom-ssh.service"] = unit("custom-ssh.service")
        self.fixture.listing = "custom-ssh.service loaded active running Custom SSH\n"
        result = self.fixture.detect()
        custom = self.services(result)["custom-ssh.service"]
        self.assertEqual(custom["software"], "OpenSSH")
        self.assertFalse(custom["supported"])

    def test_process_name_without_trusted_executable_is_not_evidence(self):
        self.fixture.process(297, 1, "/tmp/sshd", ["sshd: alice@pts/0"])
        result = self.fixture.detect()
        self.assertEqual(result["session_software"], "unknown")
        self.fixture.process(297, 1, "/usr/sbin/sshd (deleted)", ["sshd: alice@pts/0"])
        self.assertEqual(self.fixture.detect()["session_software"], "unknown")

    def test_missing_package_owner_is_not_high_confidence(self):
        self.fixture.owners.clear()
        result = self.fixture.detect()
        self.assertEqual(result["session_software"], "OpenSSH")
        self.assertEqual(result["confidence"], "medium")
        self.assertFalse(any(service["supported"] for service in result["services"]))

    def test_legacy_hotstone_without_privileged_evidence_is_only_a_hint(self):
        self.fixture.process(297, 1, "/usr/bin/python3.11",
                             ["python3", "/usr/lib/hotstone-login/hotstone_logind.py"],
                             "/system.slice/system-hotstone-login.slice/hotstone-login@12.service")
        result = self.fixture.detect()
        self.assertEqual(result["session_software"], "HotStone")
        self.assertEqual(result["confidence"], "medium")
        self.assertIn("legacy", result["explanation"])
        self.fixture.process(297, 1, "/usr/bin/python3.11",
                             ["python3", "/usr/lib/hotstone-login/hotstone_logind.py"])
        self.assertEqual(self.fixture.detect()["session_software"], "unknown")

    def test_permission_errors_unbooted_systemd_and_missing_dpkg_are_conservative(self):
        def unavailable(*args, **kwargs):
            raise FileNotFoundError("unavailable")
        result = detect_ssh(proc_root=self.fixture.path, pid=99999, runner=unavailable, environ={})
        self.assertEqual(result["session_software"], "unknown")
        self.assertEqual(result["services"], [])

    def test_bounded_process_ancestry_survives_cycles(self):
        self.fixture.process(300, 299, "/usr/bin/python3", [])
        self.fixture.process(299, 300, "/usr/bin/bash", [])
        result = self.fixture.detect()
        self.assertEqual(result["session_software"], "unknown")

    def test_language_changes_explanations_but_not_machine_fields(self):
        en = self.fixture.detect()
        set_language("de")
        de = self.fixture.detect()
        self.assertEqual(en["session_software"], de["session_software"])
        self.assertEqual(en["confidence"], de["confidence"])
        self.assertIn("Prozesskette", de["explanation"])
        self.assertNotEqual(en["explanation"], de["explanation"])


class HotStoneDetectionTests(unittest.TestCase):
    def setUp(self):
        set_language("en")
        self.addCleanup(set_language, "en")
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.fixture = EvidenceFixture(self.temp.name)
        self.patches = self.fixture.patches()
        self.addCleanup(self.patches.close)
        old_proc = self.fixture.root / 'other-proc'
        old_proc.mkdir()
        self.system = Fixture(old_proc)
        self.system.units['hotstone-login.service'] = unit('hotstone-login.service', **self.fixture.service,
              ExecStart='{ path=/usr/bin/python3 ; argv[]=/usr/bin/python3 -I -B /usr/lib/hotstone-login/login_server.py ; }')
        self.system.units['hotstone-login.socket'] = unit('hotstone-login.socket', MainPID='0',
                                                        Triggers='hotstone-login.service')

    def detect(self):
        return detect_ssh(proc_root=self.fixture.proc, pid=50, runner=self.system.run, environ={})

    def test_privileged_pam_monitor_is_recognized_across_sudo_and_logind_scope(self):
        result = self.detect()
        self.assertEqual((result['session_software'], result['confidence']), ('HotStone', 'high'))
        self.assertIn('privileged HotStone PAM monitor', result['explanation'])
        hotstone = {item['name']: item for item in result['services'] if item['software'] == 'HotStone'}
        self.assertEqual(set(hotstone), {'hotstone-login.service', 'hotstone-login.socket'})
        self.assertTrue(all(not item['supported'] for item in hotstone.values()))

    def test_broker_or_monitor_arguments_without_private_proof_do_not_prove_authentication(self):
        (self.fixture.directory / '40.json').unlink()
        self.assertEqual(self.detect()['session_software'], 'unknown')

    def test_wrong_boot_uid_invocation_or_start_ticks_do_not_prove_authentication(self):
        for changes in ({'boot': '99999999-2222-4333-8444-555555555555'}, {'uid': 1001},
                        {'invocation': 'f' * 32}, {'start_ticks': 9000}, {'user': 'root'}):
            with self.subTest(changes=changes):
                self.fixture.record(**changes)
                self.assertEqual(self.detect()['confidence'], 'unknown')

    def test_monitor_must_still_run_as_root(self):
        self.fixture.process(40, 30, uid=1000)
        self.assertEqual(self.detect()['session_software'], 'unknown')

    def test_unrelated_valid_record_does_not_identify_this_session(self):
        self.fixture.process(45, 30, uid=1000)
        self.assertEqual(self.detect()['session_software'], 'unknown')

    def test_service_must_be_current_root_supervisor(self):
        original = self.system.units['hotstone-login.service'].copy()
        for changes in ({'User': 'alice'}, {'ActiveState': 'inactive'}, {'InvocationID': 'f' * 32},
                        {'MainPID': '999'}, {'MainPID': '40'}, {'LoadState': 'not-found'}):
            with self.subTest(changes=changes):
                self.system.units['hotstone-login.service'] = {**original, **changes}
                self.assertEqual(self.detect()['session_software'], 'unknown')

    def test_world_readable_or_symlinked_evidence_fails_closed(self):
        path = self.fixture.directory / '40.json'
        path.chmod(0o644)
        self.assertEqual(self.detect()['confidence'], 'unknown')
        path.chmod(0o600)
        moved = path.with_name('outside.json')
        path.rename(moved)
        path.symlink_to(moved)
        self.assertEqual(self.detect()['confidence'], 'unknown')

    def test_tmux_attachments_stay_ambiguous_even_with_original_authenticated_record(self):
        self.fixture.process(45, 40, uid=1000, exe='/usr/bin/tmux', args=['tmux'])
        result = self.detect()
        self.assertEqual(result['confidence'], 'unknown')
        self.assertIn('tmux or screen', result['explanation'])

    def test_privileged_detection_is_read_only(self):
        self.detect()
        for args in self.system.calls:
            if args[0] == 'systemctl':
                self.assertTrue('show' in args or 'list-units' in args)
            self.assertFalse(set(args) & {'start', 'stop', 'enable', 'disable'})


if __name__ == "__main__":
    unittest.main()
