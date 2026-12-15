"""Reproduce the Debian 13 server inventory without touching running services."""
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src" / "hotstone-login"))
import installer
import setup_guidance
import setup_switch as switch
import setup_wizard as wizard
from setup_config import Settings
from setup_detection import KEYGEN, LOCAL_SOCKET
from setup_i18n import set_language
from setup_users import AccountPlan
from test_detection import Fixture, unit
from test_wizard import FakeUI


class DebianHandoverTests(unittest.TestCase):
    def setUp(self):
        set_language("en")
        self.addCleanup(set_language, "en")
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.base = Path(work.name)
        f = self.fixture = Fixture(self.base)
        f.units["ssh.socket"].update(ActiveState="inactive", UnitFileState="disabled")
        self.key = f.units[KEYGEN] = unit(
            KEYGEN, ActiveState="inactive", SubState="dead", Type="oneshot", NeedDaemonReload="no",
            ExecStart="{ path=ssh-keygen ; argv[]=ssh-keygen -A ; ignore_errors=no ; }")
        f.owners[self.key["FragmentPath"]] = "openssh-server"
        f.owners["/usr/bin/ssh-keygen"] = "openssh-client"
        self.sock = f.units[LOCAL_SOCKET] = unit(
            LOCAL_SOCKET, UnitFileState="generated", SubState="listening", NeedDaemonReload="no",
            Accept="yes", Listen="/run/ssh-unix-local/socket (Stream)",
            FragmentPath="/run/systemd/generator/sshd-unix-local.socket")
        instance = "sshd@sshd-keygen.service"
        f.units[instance] = unit(instance, ActiveState="inactive", UnitFileState="static",
                                 FragmentPath="/usr/lib/systemd/system/sshd@.service")
        f.listing = (f"{KEYGEN} loaded inactive dead Generate host keys\n"
                     f"{instance} loaded inactive dead Per-connection service\n"
                     f"{LOCAL_SOCKET} loaded active listening Local SSH\n")

    def gates(self, blocked=None):
        report = self.fixture.detect()
        self.assertEqual(wizard.switch_supported(report), blocked is None)
        def state(name):
            self.assertIn(name, ("ssh.service", "ssh.socket"))
            return {"active": name == "ssh.service",
                    "enabled": "enabled" if name == "ssh.service" else "disabled"}
        with patch.object(installer, "detect_ssh", return_value=report), \
                patch.object(switch, "detect_ssh", return_value=report), \
                patch.object(switch, "unit_state", side_effect=state), patch.object(switch, "ctl") as ctl:
            if blocked:
                for check in (installer.require_supported_handover, switch._standard_states):
                    with self.assertRaises(ValueError) as error:
                        check()
                    self.assertIn(blocked, str(error.exception))
            else:
                installer.require_supported_handover()
                self.assertEqual(set(switch._standard_states()), {"ssh.service"})
            ctl.assert_not_called()
        return report

    def test_debian_13_helpers_are_preserved_and_never_switch_targets(self):
        report = self.gates()
        helpers = {s["name"]: s["preserved"] for s in report["services"] if s["preserved"]}
        self.assertEqual(helpers, {KEYGEN: "host-keys", LOCAL_SOCKET: "local-unix"})
        self.assertFalse(any(s["supported"] for s in report["services"] if s["name"] in helpers))
        self.assertTrue(wizard.switch_supported(dict(report, session_software="HotStone")))
        self.assertFalse(wizard.switch_supported(dict(report, confidence="medium")))
        self.assertFalse(wizard.switch_supported(dict(report, session_software="unknown")))

    def test_alternate_package_path_and_oneshot_active_exited(self):
        path = "/lib/systemd/system/" + KEYGEN
        self.fixture.owners[path] = "openssh-server"
        self.key.update(ActiveState="active", SubState="exited", FragmentPath=path,
                        ExecStart="{ path=/usr/bin/ssh-keygen ; argv[]=/usr/bin/ssh-keygen -A ; }")
        self.gates()

    def test_generator_requires_package_command_and_unmodified_files(self):
        for field, value in (("ExecStart", "{ path=/usr/sbin/sshd ; }"), ("ExecStart", ""),
                             ("ExecStart", self.key["ExecStart"] * 2),
                             ("ExecStart", self.key["ExecStart"].replace("-A", "-A -f /tmp/other")),
                             ("FragmentPath", "/etc/systemd/system/" + KEYGEN), ("Type", "simple"),
                             ("DropInPaths", "/etc/custom.conf"), ("NeedDaemonReload", "yes"),
                             ("User", "alice"), ("Triggers", "ssh.service")):
            with self.subTest(field=field, value=value), patch.dict(self.key, {field: value}):
                self.gates(KEYGEN)
        for path in (self.key["FragmentPath"], "/usr/bin/ssh-keygen"):
            with self.subTest(path=path), patch.dict(self.fixture.owners, {path: "other"}):
                self.gates(KEYGEN)
        with patch.object(self.fixture, "verify_output", "??5??????   " + self.key["FragmentPath"] + "\n"):
            self.gates(KEYGEN)
        with patch.object(self.fixture, "client_verify_output", "??5??????   /usr/bin/ssh-keygen\n"):
            self.gates(KEYGEN)

    def test_local_socket_must_have_one_unambiguous_unix_endpoint(self):
        local = self.sock["Listen"]
        for listen in ("", "0.0.0.0:22 (Stream)", "[::]:2222 (Stream)", "vsock::22 (Stream)",
                       "/run/host/unix-export/ssh (Stream)", "22 (Stream)\nListen=" + local,
                       local + "\nListen=127.0.0.1:22 (Stream)", local + "\nListen=" + local):
            with self.subTest(listen=listen), patch.dict(self.sock, Listen=listen):
                self.gates(LOCAL_SOCKET)
        for field, value in (("Accept", "no"), ("Triggers", "ssh.service"),
                             ("UnitFileState", "enabled"), ("DropInPaths", "/etc/custom.conf"),
                             ("NeedDaemonReload", "yes"), ("FragmentPath", "/etc/systemd/system/" + LOCAL_SOCKET)):
            with self.subTest(field=field), patch.dict(self.sock, {field: value}):
                self.gates(LOCAL_SOCKET)

    def test_parallel_network_or_unknown_service_always_blocks(self):
        for name in ("sshd-vsock.socket", "other-ssh.socket", "custom-ssh.service",
                     "hotstone-login-extra-ssh.socket", "dropbear.service"):
            with self.subTest(name=name), patch.dict(self.fixture.units, {name: unit(name)}), \
                    patch.object(self.fixture, "listing", self.fixture.listing + name + " loaded active running\n"):
                self.gates(name)
        self.fixture.units["ssh.socket"]["DropInPaths"] = "/etc/custom.conf"
        self.gates("ssh.socket")

    def test_inventory_must_be_complete(self):
        f = self.fixture
        with patch.object(f, "listing", f.listing + "other-ssh.socket loaded active listening\n"):
            self.gates("other-ssh.socket")
        with patch.object(f, "listing", "z" * 262145):
            self.gates("complete systemd service list")
        with patch.object(f, "listing", "".join(f"ssh-{i}.service loaded inactive dead\n" for i in range(70))):
            self.gates("64 relevant units")

    def test_cli_inspection_only_reads_the_report(self):
        for accept, expected, message in (("yes", 0, "Option 1 passed"), ("no", 1, "Option 1 is unavailable")):
            output = StringIO()
            with patch.dict(self.sock, Accept=accept), patch.object(installer, "detect_ssh", side_effect=self.fixture.detect), \
                    patch.object(installer.os, "getuid", return_value=0), patch.object(installer, "CONFIG", self.base / "absent"), \
                    patch.object(installer, "Execution", side_effect=AssertionError("setup started")), \
                    patch.object(Path, "is_dir", return_value=True), patch.dict(installer.os.environ, SYSTEMD_OFFLINE="0", DPKG_ROOT=""), \
                    patch.object(installer.os, "umask"), redirect_stdout(output):
                self.assertEqual(installer.main(["--lang", "en", "--check-openssh"]), expected)
            self.assertIn(message, output.getvalue())
            self.assertIn(LOCAL_SOCKET, output.getvalue())

    def test_confirmed_handover_checks_managed_hotstone_service(self):
        def properties(action, name, *args, **kwargs):
            self.assertEqual(action, "show")
            self.assertNotEqual(name, "hotstone-login.socket")
            if name == "hotstone-login.service":
                return "LoadState=loaded\nActiveState=active\nUnitFileState=enabled"
            return "LoadState=loaded\nActiveState=inactive\nUnitFileState=disabled"
        out = StringIO()
        with patch("setup_system.ctl", side_effect=properties), patch("setup_config.ACTIVE", self.base / "none"), \
                redirect_stdout(out):
            setup_guidance.status()
        self.assertIn("hotstone-login.service", out.getvalue())
        self.assertIn("HotStone is active / enabled", out.getvalue())
        self.assertNotIn("not listening", out.getvalue())
        self.assertNotIn("No listed SSH service", out.getvalue())

    def test_step_five_shows_option_or_specific_reason_in_each_language(self):
        for language, local, reason in (("en", "local Unix socket", "Option 1 is unavailable"),
                                        ("de", "lokale Unix-Socket", "Option 1 ist gesperrt")):
            set_language(language)
            for bad in (False, True):
                draft = wizard.Draft(Settings("alice", "0.0.0.0", 2223, Path("/tmp/login.pub"),
                                             destination="server.example", banner=""),
                                     AccountPlan("alice", create=True, admin=True, password="unused"))
                ui = FakeUI(("choose", "2" if bad else "1"), ("yes", True), ("yes", False),
                            ("yes", True))
                with patch.dict(self.sock, Accept="no" if bad else "yes"), \
                        patch.object(wizard, "detect_ssh", side_effect=self.fixture.detect), \
                        patch.object(wizard, "CONFIG", self.base / "new.toml"):
                    wizard.service_step(ui, draft)
                lines = "\n".join(ui.pages[0][2])
                self.assertEqual(set(dict(ui.questions[0][1])), {"2"} if bad else {"1", "2"})
                if bad:
                    for part in (reason, LOCAL_SOCKET, "active", "generated"):
                        self.assertIn(part, lines)
                else:
                    self.assertIn(local, lines)
                    self.assertEqual(draft.settings.ssh_policy, "deactivate")
