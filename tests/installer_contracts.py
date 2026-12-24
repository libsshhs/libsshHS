"""Linux integration contracts for the standalone setup. Run as an ordinary user.

All test keys and files live in a temporary directory. Service, package and
privileged account operations use test doubles. No terminal or VPS is required.
"""
import io
import json
import os
import pwd
import socket
import struct
import subprocess as sp
import sys
import tempfile
import unittest
from contextlib import closing, redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

SOURCE = (Path(__file__).resolve().parents[1] / "server/setup/src/hotstone-login").resolve()
sys.path.insert(0, str(SOURCE))

import channel
import enroll
import forward_endpoints
import hotstone_logind
import installer
import listener_config
import listener_runtime
import login_keys
import login_server
import pam_session
import runtime_identity
import server_keys
import session_evidence
import session_runner
import setup_access
import setup_account
import setup_config
import setup_guidance
import setup_probe
import setup_production_probe
import setup_recovery_package as recovery
import setup_service
import setup_switch
import setup_system
import setup_ui
import setup_users
import setup_wizard as wizard
import sftp_service
import transport_worker


def result(value="", code=0):
    return sp.CompletedProcess([], code, stdout=value, stderr="")


class Contracts(unittest.TestCase):
    def setUp(self):
        if not os.getuid() or not os.geteuid():
            self.fail("Use a non-root test account.")
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.account = pwd.getpwuid(os.getuid())
        self.user = self.account.pw_name
        self.auth = self.base / "login.pub"
        self.cfg = setup_config.Settings(self.user, "192.0.2.1", 2223, self.auth)

    def test_exact_package_plan_before_any_change(self):
        stage = self.base / "stage"
        stage.mkdir()
        with self.assertRaises(ValueError):
            installer.package(self.base, installer.APP)
        names = [installer.NATIVE, installer.APP]
        for name in names:
            (self.base / (name + "_2_amd64.deb")).touch()
        with (patch.object(installer, "package_status") as state,
              patch.object(installer, "version_in_deb", return_value="2"),
              patch.object(installer, "run") as call):
            state.return_value = ("not-installed", "")
            self.assertEqual(installer.prepare_packages(self.base, stage), [(n, "") for n in names])
            state.return_value = ("installed", "2")
            self.assertEqual(installer.prepare_packages(self.base, stage), [])
            state.return_value = ("half-configured", "1")
            with self.assertRaisesRegex(ValueError, "half-configured"):
                installer.prepare_packages(self.base, stage)
            call.assert_not_called()
            state.return_value = ("installed", "3")
            call.return_value = result()
            with self.assertRaises(ValueError):
                installer.prepare_packages(self.base, stage)
            self.assertEqual(call.call_args.args[0], ["dpkg", "--compare-versions", "3", "gt", "2"])
        (self.base / (installer.APP + "_1_amd64.deb")).touch()
        with self.assertRaises(ValueError):
            installer.package(self.base, installer.APP)

    def test_inspection_banner_and_failure_explanations(self):
        with patch.object(installer, "as_user", return_value=result(b'{"client":"test"}')) as call:
            self.assertEqual(installer.inspect_key(self.account, self.cfg, "sample"), {"client": "test"})
            self.assertEqual(call.call_args.args[3], b"sample\n")
            settings = Mock(authorized_key=self.auth)
            self.assertTrue(installer.validate_banner(settings, "/example"))
            call.side_effect = sp.CalledProcessError(1, [])
            self.assertFalse(installer.validate_banner(settings, "/example"))
        with (patch.object(installer, "RECORD", self.base / "r"),
              patch.object(installer, "ACCOUNT_RECORD", self.base / "a")):
            execution = Mock(log_path=self.base / "test.log", account_rollback={"account_removed": True, "name": self.user})
            for detail, expected in (("pam_lastlog2", "/var/lib/lastlog"), ("separate logind session", "systemd-logind"),
                                     ("pam_open_session failed", "PAM"), ("Production login test failed", "temporary"),
                                     ("other", "F3")):
                execution.text.return_value = detail + ' {"event":"session_denied"}'
                lines = installer.failure_lines(execution)
                self.assertIn(expected, lines[0])
                self.assertIn("Keep Window A open", "\n".join(lines))
                self.assertIn(self.user, "\n".join(lines))

    def test_enroll_replace_and_restore_local_key(self):
        # Only the temporary directory's world-writable ancestors differ from a deployed home.
        home = self.base / "home"
        dest = home / ".config/hotstone-login"
        keyfile = dest / "authorized_key.pub"
        account = SimpleNamespace(pw_dir=str(home), pw_name=self.user)
        first = login_keys.generate(self.base / "first", None)
        second = login_keys.generate(self.base / "second", None)
        public = self.base / "first.pub"
        self.assertEqual(login_keys.fingerprint(login_keys.public_file(public)), login_keys.fingerprint(first))
        with (patch.object(pwd, "getpwuid", return_value=account),
              patch.object(hotstone_logind, "check_directory"),
              patch.object(setup_account, "check_directory"),
              patch.object(sys, "argv", ["enroll", "--authorize", str(public)]), redirect_stdout(io.StringIO())):
            enroll.main()
            original = keyfile.read_bytes()
            self.assertEqual(original, login_keys.public_line(first))
            with self.assertRaises(ValueError):
                setup_account.key_files(dest, dest / "host_ed25519")
            self.assertEqual(len(setup_account.key_files(dest, keyfile)), 3)
            work = self.base / "pending"
            work.mkdir(mode=0o700)
            with patch.object(os, "umask"), patch.object(sys, "stdin", io.StringIO(login_keys.public_line(second).decode())):
                sys.argv = ["setup_account", "prepare", str(work), str(keyfile)]
                setup_account.main()
            setup_account.commit(work, dest, keyfile)
            self.assertEqual(keyfile.read_bytes(), login_keys.public_line(second))
            setup_account.restore(work, dest, keyfile)
            self.assertEqual(keyfile.read_bytes(), original)

    def test_network_defaults_and_switch_policy(self):
        with (patch.dict(os.environ, {"SSH_CONNECTION": "", "SUDO_USER": self.user}),
              patch.object(wizard, "CONFIG", self.base / "cfg"), patch.object(wizard, "ACTIVE", self.base / "active"),
              patch.object(setup_config, "UNITS", self.base),
              patch.object(sp, "check_output", return_value="127.0.0.1 192.0.2.1 fe80::1%test"),
              patch.object(wizard, "ctl", return_value="*:2223")):
            self.assertTrue(wizard.bound("::", 2223))
            self.assertFalse(wizard.bound("::", 2224))
            self.assertEqual(len(setup_access._local_addresses()), 3)
            draft = SimpleNamespace(settings=wizard.defaults())
            self.assertEqual(draft.settings.address, self.cfg.address)
            ui = Mock()
            ui.ask.side_effect = ["0.0.0.0", "2224", "server.example.org"]
            with patch.object(wizard, "available", side_effect=[OSError(), None, None]), patch.object(wizard, "access_guard"):
                wizard.network_step(ui, draft)
                self.assertEqual(draft.settings.port, 2224)
                self.assertEqual(draft.settings.destination, "server.example.org")
                def select(rows, rotate, hint):
                    self.assertNotEqual(rotate("1", 1)[0], rows[0])
                    self.assertEqual(rotate("3", 1)[2], rows[2])
                ui.settings_menu.side_effect = select
                wizard.service_options(ui, draft, "deactivate")
                self.assertTrue(draft.settings.autostart)
                self.assertFalse(draft.settings.sftp)
        with (patch.object(wizard, "unit_state", return_value={"enabled": "enabled", "active": True}),
              patch.object(wizard.shutil, "which", return_value="/usr/bin/sudo"),
              patch.object(sp, "run", return_value=result()) as run):
            wizard.handover_ready(self.cfg)
            self.assertIn("-l", run.call_args.args[0])
            run.return_value = result(code=1)
            with self.assertRaises(ValueError):
                wizard.handover_ready(self.cfg)

    def test_console_and_window_instructions(self):
        for term in ("truecolor", ""):
            with (patch.dict(os.environ, {"COLORTERM": term, "TERM": "xterm-256color"}),
                  setup_ui.Console(plain=True, input_stream=io.StringIO("\n"), output_stream=io.StringIO()) as ui):
                self.assertFalse(ui.interactive)
                with ui.suspend():
                    ui.set_language("de")
                    self.assertEqual(ui.language, "de")
                    ui.set_language("en")
                ui.wait_status("refresh")
                self.assertIsNone(ui._refresh)
        with redirect_stdout(io.StringIO()) as out, patch.object(setup_guidance, "connection"):
            setup_guidance.login_test(self.cfg, {"host": "H", "client": "C"}, takeover=True)
            text = out.getvalue()
            for word in ("Window A", "Window B", "id -un", "sudo -l", "exit", "PS C:"):
                self.assertIn(word, text)

    def test_service_state_and_nonblocking_lock(self):
        with (patch.object(setup_system, "LOCK", self.base / "lock"),
              patch.object(setup_system, "_OWNER", os.getuid())):
            with setup_system.lock(), self.assertRaises(RuntimeError):
                setup_system.lock()
        with patch.object(setup_system, "run", side_effect=[result("disabled"), result("inactive")] + [result()] * 3) as run:
            setup_system.restore_unit("sample", {"active": True, "enabled": "enabled"})
            self.assertEqual([c.args[0][1] for c in run.call_args_list],
                             ["is-enabled", "is-active", "enable", "reset-failed", "start"])
        with patch.object(setup_system, "run", side_effect=[result("disabled"), result("activating")]):
            with self.assertRaises(RuntimeError):
                setup_system.unit_state("sample")
        with (patch.object(setup_service, "trusted_file", return_value=b"settings"),
              patch.object(setup_service, "ctl") as ctl, patch.object(setup_service, "_wait", return_value="active")):
            self.assertEqual(setup_service.start(self.cfg), "active")
            self.assertEqual([c.args[0] for c in ctl.call_args_list], ["reset-failed", "start"])
        idle = result("LoadState=loaded\nActiveState=inactive\nMainPID=0\nControlPID=0")
        runtime_identity.require_stopped_units(systemd=self.base, run=Mock(side_effect=[result(), idle, idle]))
        with self.assertRaises(RuntimeError):
            runtime_identity.require_stopped_units(systemd=self.base, run=Mock(side_effect=[result(),result("ActiveState=active")]))

    def test_ordinary_user_boundaries(self):
        backend = setup_users.SystemBackend()
        self.assertEqual(backend.effective_uid(), os.geteuid())
        self.assertEqual(backend.account(self.user), self.account)
        self.assertIn(self.account, backend.accounts())
        self.assertEqual(backend.home_owner(self.account), os.getuid())
        self.assertEqual(backend.home(self.user), Path("/home") / self.user)
        self.assertEqual(backend.group("root").gr_gid, 0)
        self.assertEqual(backend.mail_paths(self.user)[0].name, self.user)
        self.assertTrue(backend.executable("sh"))
        self.assertTrue(backend.has_processes(os.getuid()))
        self.assertGreater(setup_switch.stamp()["usec"], 0)
        self.assertEqual(session_evidence.start_ticks(os.getpid()), setup_access._process(os.getpid())["start"])
        # A service manager may hide the ancestors of this unprivileged test.
        with (patch.object(os, "getpid", return_value=42),
              patch.object(setup_access, "_process", return_value={"pid": 42, "parent": 1}) as lookup):
            self.assertEqual(setup_access._ancestry()[0]["pid"], 42)
            lookup.return_value = {"pid": 42, "parent": 42}
            with self.assertRaises(PermissionError):
                setup_access._ancestry()
        with redirect_stdout(io.StringIO()) as stream:
            setup_access._safe_print("ok")
            self.assertEqual(stream.getvalue(), "ok\n")
        for fn, args in [(server_keys.prepare, (self.base,)), (setup_production_probe.prerequisites, (self.account,)),
                         (server_keys.load_host, (self.auth,)), (server_keys.load_login, (self.auth,)),
                         (listener_runtime._status_directory, (self.auth, 0))]:
            with self.subTest(fn=fn.__name__), self.assertRaises(PermissionError):
                fn(*args)
        with self.assertRaises(PermissionError):
            server_keys.commit(self.base, b"", user=self.user)
        with self.assertRaises(PermissionError), pam_session._accounting_files([self.auth]):
            self.fail("Untrusted login history destination accepted")

    def test_control_and_recovery_boundaries(self):
        with patch.dict(os.environ, {"DPKG_ROOT": str(self.base)}):
            self.assertEqual(recovery.require_independent_access(), {"kind": "offline"})
        with patch.object(setup_access, "authorize_local_removal", return_value="local"):
            self.assertEqual(recovery.authorize_local_removal(), "local")
        self.assertFalse(recovery._ancestor_owns_lock(self.base.stat()))
        with patch.object(sp, "run", return_value=result("MainPID=123\nActiveState=active\n")):
            self.assertEqual(setup_access._properties("test")["MainPID"], "123")
            self.assertEqual(recovery._ctl("status", "test").returncode, 0)
        with patch.object(sys, "argv", ["listener", "--user", self.user]), redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as exc:
                listener_config.main()
            self.assertEqual(exc.exception.code, 2)
        with patch.object(sys, "argv", ["server"]), self.assertRaises(PermissionError):
            login_server.main()
        with patch.object(login_server, "ListenerSupervisor") as cls:
            login_server.supervise("socket", Mock(), None)
            cls.return_value.run.assert_called_once_with()
            self.assertFalse(cls.call_args.kwargs["managed"])
        self.assertEqual(listener_config.forwarding_endpoint("remote", "::1", 2223), (2, b"::1", 2223))
        with self.assertRaises(ValueError):
            listener_config.forwarding_endpoint("remote", "0.0.0.0", 2223)

    def test_session_identity_and_pinned_probe(self):
        a = self.account
        spec = dict(uid=a.pw_uid, gid=a.pw_gid, user=self.user, shell=a.pw_shell,
                    executable=a.pw_shell, argv=[a.pw_shell], home=a.pw_dir)
        with tempfile.TemporaryFile() as fp:
            fp.write(json.dumps(spec).encode())
            fp.seek(0)
            self.assertEqual(session_runner.load_spec(os.dup(fp.fileno())), (spec, a))
        key = login_keys.public_line(login_keys.generate(self.base / "host", None))
        def stdin():
            return patch.object(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(key)))
        with stdin(), patch.object(setup_probe, "endpoint_checks") as check:
            setup_probe.production_client(self.base, self.cfg, 2223)
            self.assertEqual(check.call_args.args[-1], key)
        refusal = sp.CompletedProcess([], 255, stdout=b"", stderr=b"Permission denied (publickey)")
        with stdin(), patch.object(sp, "run", return_value=refusal) as run, redirect_stdout(io.StringIO()):
            setup_probe.live(self.base, self.cfg)
            self.assertIn("StrictHostKeyChecking=yes", run.call_args.args[0])
            self.assertIn(key.strip(), (self.base / "live_known_hosts").read_bytes())

    def test_scoped_forwarding_and_empty_agent(self):
        field = sftp_service.api["field"]
        with closing(forward_endpoints.RemoteSockets()) as remote:
            request = field(b"127.0.0.1") + bytes(4)
            port = int.from_bytes(remote.event(22, 0, request, None, False, 2), "big")
            self.assertGreater(port, 0)
            other, transport = socket.socketpair()
            with other, transport, socket.create_connection(("127.0.0.1", port), timeout=2) as peer:
                self.assertEqual(remote.event(23, 1, b"", other, False, 2)[:1], b"\x02")
                peer.sendall(b"ok")
                self.assertEqual(remote.event(23, 0, b"\x02", other, False, 2), b"\x03ok")
                remote.event(26, 0, b"", other, False, 2)
                self.assertIsNone(remote.peer)
        address = os.fsencode(self.base / "private.sock")
        with closing(forward_endpoints.SelectedEndpoint(3, address, 0)) as local:
            self.assertEqual(local.event(51, 3, field(address), None, False, 2), b"\x01")
            self.assertTrue(os.path.exists(address))
        self.assertFalse(os.path.exists(address))
        # A private fake agent answers with an empty list. No system agent participates.
        with closing(forward_endpoints.AgentSocket()) as agent, redirect_stderr(io.StringIO()):
            self.assertEqual(agent.permit(), b"\x01")
            agent.listeners[0].settimeout(3)
            agent.start(agent.command)
            with agent.listeners[0].accept()[0] as fake:
                fake.settimeout(3)
                with fake.makefile("rb") as stream:
                    self.assertEqual(stream.read(5), field(b"\x0b"))
                fake.sendall(field(b"\x0c" + bytes(4)))
            agent.job.join(3)
            self.assertEqual(agent.result, 0)

    def test_interrupt_in_draft_and_during_transaction(self):
        execution = Mock(phase="wizard", cancel_pending=False, ui=None)
        signals = {}
        def stop():
            handler = signals[installer.signal.SIGINT]
            execution.phase = "changes"
            handler()
            self.assertTrue(execution.cancel_pending)
            execution.phase = "wizard"
            handler()
            self.fail("A draft must be cancelled immediately")
        with (patch.dict(os.environ, {"DPKG_ROOT": "", "SYSTEMD_OFFLINE": "0"}),
              patch.object(installer, "Execution", return_value=execution),
              patch.object(installer, "lock", side_effect=stop),
              patch.object(installer.signal, "signal", side_effect=signals.__setitem__),
              patch.object(os, "getuid", return_value=0), patch.object(os, "umask"),
              patch.object(Path, "is_dir", return_value=True),
              redirect_stderr(io.StringIO()) as err, redirect_stdout(io.StringIO()) as out):
            self.assertEqual(installer.main(["--apply", "--lang", "en"]), 130)
            self.assertIn("Window B", err.getvalue() + out.getvalue())
            execution.close.assert_called_once()

    def test_transport_refuses_unbound_signing(self):
        # The real broker tests never request a raw signature. Exercise the
        # explicit rejection callback using an in-memory stand-in for the ABI.
        settings = {"library": "test", "user": "example", "host": "", "login": "", "timeout": 1}
        native = Mock()
        native.dll.libsshHS_server_privsep_version.return_value = 1
        def verify(user, host, login, read, write, sign, event, **options):
            with self.assertRaisesRegex(PermissionError, "Unbound"):
                sign(b"")
        native.run.side_effect = verify
        with (patch.object(sys, "argv", ["worker", "3"]), patch.object(transport_worker, "os") as operating,
              patch.object(transport_worker, "socket"), patch.object(transport_worker, "Library", return_value=native),
              patch.object(transport_worker, "receive", return_value=(transport_worker.BOOTSTRAP, 0, json.dumps(settings))),
              patch.object(transport_worker, "install")):
            operating.getuid.return_value = os.getuid()
            operating.dup.return_value = 4
            operating.open.return_value = 5
            operating.dup2.return_value = None
            operating.close.return_value = None
            transport_worker.main()
            native.run.assert_called_once()

    def test_brokered_stream_and_banner(self):
        def launch(*args):
            return SimpleNamespace(stdin=tempfile.TemporaryFile(), stdout=tempfile.TemporaryFile(),
                                   stderr=tempfile.TemporaryFile())
        broker = SimpleNamespace(master=None, launcher=launch)
        self.assertTrue(channel.Channel._start_brokered(broker, ["sh"], "sh", self.account, {}, b"banner"))
        try:
            self.assertEqual(broker.banner, b"banner")
            self.assertEqual(set(broker.outputs.values()), {1, 2})
            for fd in [broker.input, *broker.outputs]:
                self.assertFalse(os.get_blocking(fd))
        finally:
            for fd in [broker.input, *broker.outputs]:
                os.close(fd)

    def test_sftp_v3_virtual_home_and_rename(self):
        field = sftp_service.api["field"]
        u32 = struct.Struct(">I").pack
        def packet(op, seq, payload):
            return struct.pack(">BI", op, seq) + payload
        initial = packet(1, 3, b"")
        (self.base / "old").write_bytes(b"data")
        rename = packet(200, 1, field(b"posix-rename@openssh.com") + field(b"old") + field(b"new"))
        unknown = packet(200, 2, field(b"unsupported"))
        stat = packet(17, 3, field(b"new"))
        source = b"".join(field(body) for body in (initial, rename, unknown, stat))
        inp, out = io.BytesIO(source), io.BytesIO()
        with (patch.object(sys, "stdin", SimpleNamespace(buffer=inp)), patch.object(sys, "stdout", SimpleNamespace(buffer=out)),
              patch.object(pwd, "getpwuid", return_value=SimpleNamespace(pw_dir=str(self.base)))):
            sftp_service.main()
        self.assertEqual((self.base / "new").read_bytes(), b"data")
        out.seek(0)
        self.assertEqual(sftp_service.frame(out)[:5], packet(2, 3, b""))
        for seq, expected in ((1, 0), (2, 8)):
            self.assertEqual(sftp_service.frame(out)[:9], packet(101, seq, u32(expected)))
        self.assertEqual(sftp_service.frame(out)[:5], packet(105, 3, b""))
        self.assertIsNone(sftp_service.frame(out))
        with self.assertRaises(ValueError):
            sftp_service.frame(io.BytesIO(u32(12) + b"bad"))

    def test_sftp_account_directory_handle_and_read_only(self):
        api = sftp_service.api
        field = api["field"]
        u32 = struct.Struct(">I").pack
        with (closing(api["Root"](self.base)) as root,
              closing(api["AccountFiles"]({"account": (root, False)})) as account):
            self.assertFalse(account.select("unknown"))
            self.assertTrue(account.select("account"))
            self.assertFalse(account.select("account"))
            def send(op, data, expected=101):
                msg = account.reply(struct.pack(">BI", op, 7) + data)
                self.assertEqual(msg[:5], struct.pack(">BI", expected, 7))
                if expected == 101:
                    self.assertEqual(msg[5:9], u32(0))
                return msg[5:]
            send(14, field(b"folder") + u32(0))
            path = field(b"folder/test")
            handle = send(3, path + u32(11) + u32(0), 102)
            send(6, handle + bytes(8) + field(b"data"))
            self.assertEqual(send(5, handle + bytes(8) + u32(4), 103), field(b"data"))
            send(4, handle)
            send(9, path + u32(1) + struct.pack(">Q", 2))
            self.assertEqual((self.base / "folder/test").read_bytes(), b"da")
            directory = send(11, field(b"folder"), 102)
            self.assertIn(b"test", send(12, directory, 104))
            send(4, directory)
            with closing(api["Files"](root, read_only=True)) as readonly:
                reply = readonly.reply(struct.pack(">BI", 13, 8) + path)
                self.assertEqual(reply[5:9], u32(3))
                self.assertTrue((self.base / "folder/test").is_file())
            send(13, path)
            send(15, field(b"folder"))
            self.assertFalse((self.base / "folder").exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
