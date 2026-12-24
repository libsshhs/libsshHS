"""Isolated installer transaction tests; no root, dpkg or systemd operations.

Real temporary files and journals exercise commit/recovery decisions. Account,
package, listener and cross-UID subprocess operations are explicit mocks. The
separate native_smoke tool covers actual SSH/SFTP/PTY behavior.
"""

from contextlib import ExitStack, nullcontext
from dataclasses import replace
import json
import os
import socket
import errno
import termios
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

SOURCE = Path(__file__).resolve().parents[1] / "src" / "hotstone-login"
sys.path.insert(0, str(SOURCE))

import installer
import setup_i18n
import setup_runtime
from setup_config import Settings
from setup_ui import Navigation
from setup_users import AccountPlan
from login_keys import public_line, fingerprint


class RecordingUI:
    def __init__(self, confirmed=False):
        self.pages = []
        self.details = []
        self.confirmed = confirmed

    def page(self, step, title, lines):
        self.pages.append((step, title, list(lines)))

    def ask(self, *args, **kwargs):
        return "Q" if self.pages and self.pages[-1][0] == 8 else ""

    def copy_panel(self, text, title, prompt, **kwargs):
        self.pages.append((7, title, [text, prompt]))
        return ""

    def choose(self, *args, **kwargs):
        if self.pages and self.pages[-1][0] == 7:
            return "1" if self.confirmed else "3"
        return "1"

    def yes(self, *args, **kwargs):
        return self.confirmed

    def log_view(self, text, title=None, syntax=False):
        self.details.append((title, text))

    def close(self):
        pass


class InstallerTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.temp = self.stack.enter_context(tempfile.TemporaryDirectory(prefix="hotstone-installer-test-"))
        self.base = Path(self.temp)
        self.events = []
        setup_i18n.set_language("en")
        constants = {
            "STATE": self.base / "state", "CONFIG": self.base / "etc/server.toml",
            "BANNER": self.base / "etc/banner.txt", "ACTIVE": self.base / "state/active.toml",
            "ACTIVE_BANNER": self.base / "state/active-banner.txt",
            "RECORD": self.base / "state/installation-pending.json",
            "ACCOUNT_RECORD": self.base / "state/account-pending.json",
            "ACCOUNT_UNIT": self.base / "systemd/account.conf", "LISTEN_UNIT": self.base / "systemd/listen.conf",
            "BROKER_UNIT": self.base / "systemd/broker.conf",
        }
        for name, value in constants.items():
            self.stack.enter_context(patch.object(installer, name, value))
        for name in ("REQUEST", "PENDING", "RESULT"):
            self.stack.enter_context(patch.object(installer.setup_switch, name, self.base / "state" / (name.lower() + ".json")))
        self.stack.enter_context(patch.object(installer, "FILES", (installer.CONFIG, installer.BANNER, installer.ACTIVE,
            installer.ACTIVE_BANNER, installer.ACCOUNT_UNIT, installer.LISTEN_UNIT, installer.setup_switch.REQUEST)))
        installer.STATE.mkdir()
        self.account = SimpleNamespace(pw_name="testuser", pw_uid=os.getuid(), pw_gid=os.getgid(),
                                       pw_dir=str(self.base / "home/testuser"), pw_shell="/bin/bash", pw_gecos="Test user")
        Path(self.account.pw_dir).mkdir(parents=True)
        self.settings = Settings("testuser", "127.0.0.1", 2223,
                                 self.base / "home/testuser/.config/hotstone-login/authorized_key.pub",
                                 banner="", autostart=True, terminal="linux")
        self.args = SimpleNamespace(bundle=None, config=None, check=False, apply=False,
                                    lang=None, request_openssh_switch=False)
        self.plan = AccountPlan("testuser", create=False, admin=False)
        login = Ed25519PrivateKey.generate().public_key()
        host = Ed25519PrivateKey.generate().public_key()
        self.pins = {"client": fingerprint(login), "host": fingerprint(host), "previous": "",
                     "client_public": public_line(login).decode().strip(),
                     "host_public": public_line(host).decode().strip()}
        self.service = {"enabled": "disabled", "active": False}
        self.execution = setup_runtime.Execution(log_path=self.base / "run.log")
        old = setup_runtime.active()
        self.addCleanup(setup_runtime.set_execution, old)
        self.addCleanup(self.execution.close)
        setup_runtime.set_execution(self.execution)

        def patcher(target, name, **kwargs):
            return self.stack.enter_context(patch.object(target, name, **kwargs))
        self.patch = patcher
        patcher(Settings, "validate", return_value=self.account)
        patcher(installer.pwd, "getpwnam", return_value=self.account)
        patcher(installer.os, "chown", side_effect=lambda *a: self.events.append("chown-work"))
        mkdtemp = tempfile.mkdtemp
        patcher(installer.tempfile, "mkdtemp", side_effect=lambda **kw: mkdtemp(prefix=kw["prefix"], dir=self.base))
        self.guard = patcher(installer, "access_guard", return_value=None)
        self.available = patcher(installer, "available", return_value=None)
        patcher(installer, "require_supported_handover", return_value=None)
        patcher(installer, "handover_ready", return_value=None)
        self.prepare = patcher(installer, "prepare_packages", return_value=[])
        self.command = patcher(installer, "run", return_value=subprocess.CompletedProcess([], 0, b"", b""))
        self.probe = patcher(installer, "as_user", side_effect=self.probe_call)
        self.key = patcher(installer, "keys", side_effect=self.keys_call)
        self.control = patcher(installer, "ctl", side_effect=self.ctl_call)
        patcher(installer.setup_finish, "unit_rows", return_value=["mock unit"] * 5)
        patcher(installer, "unit_state", side_effect=lambda unit: dict(self.service))
        self.restore = patcher(installer, "restore_unit", side_effect=self.restore_call)
        self.user_apply = patcher(installer.setup_users, "apply", side_effect=self.apply_call)
        self.user_finish = patcher(installer.setup_users, "finish", side_effect=self.finish_call)
        self.user_rollback = patcher(installer.setup_users, "rollback", side_effect=self.rollback_call)
        self.has_admin = patcher(installer.setup_users, "has_admin", return_value=False)
        # Privileged key storage is an explicit transaction dependency mock;
        # wire-format/fingerprint verification still uses real Ed25519 keys.
        self.root_prepare = patcher(installer.server_keys, "prepare", side_effect=lambda stage:
            {name: self.pins[name] for name in ("host", "host_public")})
        self.root_commit = patcher(installer.server_keys, "commit", return_value=None)
        self.production_probe = patcher(installer.setup_production_probe, 'check',
            side_effect=lambda *a: self.events.append('native-probe'))
        self.managed = patcher(installer.setup_service, 'managed_status', return_value=None)
        self.start_service = patcher(installer.setup_service, 'start', side_effect=lambda *a: self.ctl_call('start'))
        self.reload_service = patcher(installer.setup_service, 'reload', side_effect=lambda *a: self.events.append('reload'))
        self.independent = patcher(installer.setup_recovery_package, 'require_independent_access', return_value={'kind': 'console'})
        import setup_wizard
        patcher(setup_wizard, "bound", side_effect=lambda *a: self.service["active"])
        patcher(setup_wizard, 'openssh_state', return_value={'ssh.service': {'active': True, 'enabled': 'enabled'}})
        root_public = self.base / "root-host.pub"
        root_public.write_text(self.pins["host_public"] + "\n")
        patcher(installer.server_keys, "HOST_PUBLIC", new=root_public)

    def probe_call(self, account, script, args, **kwargs):
        self.events.append("live-probe" if args and args[0] == "--live" else "native-probe")
        return subprocess.CompletedProcess([], 0, b"", b"")

    def keys_call(self, action, account, work, settings, source=""):
        self.events.append("keys-" + action)
        return json.dumps(self.pins).encode() if action in ("prepare", "inspect") else b""

    def ctl_call(self, action, *args, **kwargs):
        self.events.append("ctl-" + action)
        if action in ("start", "stop"):
            self.service["active"] = action == "start"
        if action in ("enable", "disable"):
            self.service["enabled"] = "enabled" if action == "enable" else "disabled"
        return "active" if action == "is-active" and self.service["active"] else ""

    def restore_call(self, unit, state):
        self.events.append("restore-service")
        self.service.update(state)

    def apply_call(self, plan, record):
        self.events.append("account-apply")
        installer.save(record, {"phase": "applied", "created": plan.create})
        return {"status": "completed", "operation": "apply"}

    def finish_call(self, record):
        self.events.append("account-finish")
        # A committed installation decision must be durable first.
        self.assertEqual(json.loads(installer.RECORD.read_text())["phase"], "committed")
        self.assertTrue(self.service["active"])
        record.unlink(missing_ok=True)
        return {"status": "completed", "operation": "finish"}

    def rollback_call(self, record):
        self.events.append("account-rollback")
        record.unlink(missing_ok=True)
        return {"status": "completed", "operation": "rollback"}

    def candidate(self, **kwargs):
        return installer.run_candidate(self.args, self.settings, "ssh-ed25519 test-key", False,
                                       {"client": self.pins["client"]}, self.plan, **kwargs)

    def test_managed_reconfiguration_reloads_without_stopping_existing_connections(self):
        self.service.update(active=True, enabled='enabled')
        self.managed.return_value = {'pid': 321, 'start_ticks': 123, 'reload_seq': 1}
        self.candidate()
        self.reload_service.assert_called_once()
        self.start_service.assert_not_called()
        self.independent.assert_not_called()
        self.assertNotIn('ctl-stop', self.events)
        self.assertNotIn('ctl-start', self.events)
        self.assertLess(self.events.index('native-probe'), self.events.index('reload'))

    def test_same_port_apply_reaches_reload_with_real_availability_check(self):
        import setup_wizard
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            listener.listen(1)
            self.settings = replace(self.settings, port=listener.getsockname()[1])
            self.service.update(active=True, enabled='enabled')
            self.managed.return_value = {'pid': 321, 'start_ticks': 123, 'reload_seq': 1,
                'address': self.settings.address, 'port': self.settings.port}
            self.available.side_effect = setup_wizard.available
            self.candidate()
        self.reload_service.assert_called_once()
        self.assertNotIn('ctl-stop', self.events)
        self.assertNotIn('ctl-start', self.events)

    def test_legacy_migration_requires_independent_access_before_mutation(self):
        self.service.update(active=True, enabled='enabled')
        self.independent.side_effect = PermissionError('independent login required')
        with self.assertRaisesRegex(PermissionError, 'independent login'):
            self.candidate()
        self.user_apply.assert_not_called()
        self.root_commit.assert_not_called()
        self.control.assert_not_called()
        self.assertFalse(installer.RECORD.exists())

    def test_failed_production_login_never_activates_or_installs_candidate_keys(self):
        self.production_probe.side_effect = RuntimeError('PAM session failed')
        with self.assertRaisesRegex(RuntimeError, 'PAM session failed'):
            self.candidate()
        self.root_commit.assert_not_called()
        self.start_service.assert_not_called()
        self.reload_service.assert_not_called()
        self.assertFalse(installer.CONFIG.exists())
        self.assertIn('account-rollback', self.events)

    def test_failed_reload_restores_config_with_reload_and_no_service_stop(self):
        self.service.update(active=True, enabled='enabled')
        self.managed.return_value = {'pid': 321, 'start_ticks': 123, 'reload_seq': 1}
        installer.write(installer.CONFIG, self.settings.dump())
        installer.write(installer.ACTIVE, self.settings.dump(), 0o600)
        self.reload_service.side_effect = [RuntimeError('candidate port is busy'), {}]
        with self.assertRaisesRegex(RuntimeError, 'candidate port is busy'):
            self.candidate()
        self.assertEqual(self.reload_service.call_count, 2)
        self.assertEqual(installer.CONFIG.read_bytes(), self.settings.dump())
        self.assertNotIn('ctl-stop', self.events)
        self.assertFalse(installer.RECORD.exists())

    def test_later_recovery_cannot_stop_its_own_only_hotstone_access(self):
        stage = self.base / 'hotstone-setup-interrupted'
        stage.mkdir()
        installer.write(stage / 'candidate.toml', self.settings.dump())
        self.service.update(active=True, enabled='enabled')
        installer.save(installer.RECORD, {'schema': 3, 'mode': 'start', 'stage': str(stage),
            'account': installer.account_identity(self.account), 'packages': [], 'files': {},
            'socket': {'active': False, 'enabled': 'disabled'},
            'service': {'active': False, 'enabled': 'disabled'}, 'rebind': True})
        self.independent.side_effect = PermissionError('use independent access for recovery')
        with self.assertRaisesRegex(PermissionError, 'independent access'):
            installer.recover()
        self.assertNotIn('ctl-stop', self.events)
        self.assertNotIn('keys-restore', self.events)
        self.assertTrue(installer.RECORD.exists())
        self.assertTrue(self.service['active'])

    def test_check_only_runs_probe_without_account_service_or_config_mutation(self):
        result = self.candidate(check_only=True)
        self.assertTrue(result["checked"])
        self.user_apply.assert_not_called()
        self.user_finish.assert_not_called()
        self.user_rollback.assert_not_called()
        self.control.assert_not_called()
        self.assertFalse(installer.CONFIG.exists())
        self.assertFalse(installer.ACCOUNT_RECORD.exists())
        self.assertFalse(installer.RECORD.exists())
        self.assertIn("native-probe", self.events)
        self.assertNotIn("keys-commit", self.events)
        self.assertEqual(list(self.base.glob("hotstone-setup-*")), [])

    def test_check_only_refuses_new_account_before_any_mutation(self):
        self.plan.create = True
        with self.assertRaisesRegex(ValueError, "test-only"):
            self.candidate(check_only=True)
        self.user_apply.assert_not_called()
        self.probe.assert_not_called()
        self.assertEqual(list(self.base.glob("hotstone-setup-*")), [])

    def test_check_only_refuses_permission_addition(self):
        self.plan.admin = True
        with self.assertRaisesRegex(ValueError, "test-only"):
            self.candidate(check_only=True)
        self.user_apply.assert_not_called()
        self.control.assert_not_called()

    def test_package_preflight_failure_does_not_create_account(self):
        self.args.bundle = self.base / "bundle"
        self.plan.create = True
        self.prepare.side_effect = ValueError("missing rollback package")
        with self.assertRaisesRegex(ValueError, "rollback package"):
            self.candidate()
        self.user_apply.assert_not_called()
        self.user_rollback.assert_not_called()
        self.probe.assert_not_called()

    def test_cancel_before_first_mutation_keeps_server_unchanged(self):
        self.execution.cancel_pending = True
        with self.assertRaises(setup_runtime.Cancelled):
            self.candidate()
        self.user_apply.assert_not_called()
        self.control.assert_not_called()
        self.assertFalse(installer.RECORD.exists())

    def test_real_probe_failure_rolls_back_planned_account_and_reports_no_success(self):
        self.plan.create = True
        self.plan.password = "temporary-test-secret"
        self.production_probe.side_effect = subprocess.CalledProcessError(1, ["probe"], stderr=b"probe failed")
        with self.assertRaises(subprocess.CalledProcessError):
            self.candidate()
        self.assertEqual(self.events.index("account-apply") < self.events.index("account-rollback"), True)
        self.assertNotIn("keys-commit", self.events)
        self.assertNotIn("passed the check on its active port", self.execution.text())
        self.assertIsNone(self.plan.password)
        self.assertFalse(installer.RECORD.exists())
        self.assertFalse(installer.ACCOUNT_RECORD.exists())

    def test_changed_fingerprint_blocks_native_probe_and_activation(self):
        self.pins["client"] = "SHA256:changed"
        with self.assertRaisesRegex(ValueError, "key changed"):
            installer.run_candidate(self.args, self.settings, "key", False,
                                    {"client": "SHA256:approved"}, self.plan)
        self.probe.assert_not_called()
        self.assertNotIn("keys-commit", self.events)
        self.assertIn("account-rollback", self.events)

    def test_listener_failure_restores_keys_services_then_account(self):
        def fail_start(*args, **kwargs):
            self.events.append("failed-start")
            raise RuntimeError("could not start listener")
        self.start_service.side_effect = fail_start
        with self.assertRaisesRegex(RuntimeError, "could not start"):
            self.candidate()
        self.assertLess(self.events.index("keys-restore"), self.events.index("restore-service"))
        self.assertLess(self.events.index("restore-service"), self.events.index("account-rollback"))
        self.assertFalse(self.service["active"])
        self.assertFalse(installer.CONFIG.exists())
        self.assertFalse(installer.RECORD.exists())
        self.assertNotIn("passed the check on its active port", self.execution.text())

    def test_success_commits_installation_before_account_journal_cleanup(self):
        result = self.candidate()
        self.assertFalse(result["checked"])
        self.assertTrue(self.service["active"])
        self.assertEqual(self.service["enabled"], "enabled")
        self.assertLess(self.events.index("native-probe"), self.events.index("keys-commit"))
        self.assertLess(self.events.index("live-probe"), self.events.index("account-finish"))
        self.user_rollback.assert_not_called()
        self.assertFalse(installer.ACCOUNT_RECORD.exists())
        self.assertFalse(installer.RECORD.exists())
        self.assertEqual(Settings.load(installer.CONFIG), self.settings)
        self.assertEqual(list(self.base.glob("hotstone-setup-*")), [])
        self.root_prepare.assert_called_once()
        self.root_commit.assert_called_once()
        self.assertIn('login_server.py', installer.BROKER_UNIT.read_text())
        live_call = next(call for call in self.probe.call_args_list if call.args[2][0] == '--live')
        self.assertEqual(live_call.kwargs['data'].strip(), self.pins['host_public'].encode())
        self.assertEqual(live_call.args[2][2].name, 'candidate.toml')
        self.assertNotEqual(live_call.args[2][2], installer.ACTIVE)

    def test_check_prepares_only_temporary_root_host_identity(self):
        self.candidate(check_only=True)
        self.root_prepare.assert_called_once()
        self.root_commit.assert_not_called()
        self.assertFalse(installer.CONFIG.exists())
        self.assertFalse(installer.ACTIVE.exists())
        self.assertEqual(list(self.base.glob("hotstone-setup-*")), [])

    def test_commit_cleanup_failure_never_deletes_the_live_account(self):
        self.user_finish.side_effect = OSError("simulated journal cleanup failure")
        with self.assertRaisesRegex(OSError, "journal cleanup"):
            self.candidate()
        self.assertEqual(json.loads(installer.RECORD.read_text())["phase"], "committed")
        self.assertTrue(installer.ACCOUNT_RECORD.exists())
        self.assertTrue(self.service["active"])
        self.assertTrue(installer.CONFIG.exists())
        self.user_rollback.assert_not_called()
        self.assertNotIn("keys-restore", self.events)

    def test_manual_account_recovery_stays_pending_and_is_not_reported_as_success(self):
        installer.save(installer.ACCOUNT_RECORD, {"phase": "applied"})
        self.user_rollback.side_effect = None
        self.user_rollback.return_value = {"status": "manual_recovery", "reason": "home has user data"}
        with self.assertRaisesRegex(RuntimeError, "manual review"):
            installer.recover_all()
        self.assertTrue(installer.ACCOUNT_RECORD.exists())
        self.user_finish.assert_not_called()

    def test_invalid_installation_journal_blocks_account_rollback(self):
        installer.RECORD.write_text("invalid JSON")
        installer.save(installer.ACCOUNT_RECORD, {"phase": "applied"})
        with self.assertRaises(ValueError):
            installer.recover_all()
        self.user_rollback.assert_not_called()
        self.assertTrue(installer.ACCOUNT_RECORD.exists())

    def test_changed_account_identity_blocks_key_and_account_recovery(self):
        stage = self.base / "interrupted-stage"
        stage.mkdir()
        installer.write(stage / "candidate.toml", self.settings.dump())
        installer.save(installer.ACCOUNT_RECORD, {"phase": "applied"})
        for change in ({"pw_uid": self.account.pw_uid + 1}, {"pw_dir": str(self.base / "other-home")}, None):
            with self.subTest(change=change):
                changed = SimpleNamespace(**{**vars(self.account), **(change or {})})
                record = {"schema": 2, "account": installer.account_identity(self.account), "stage": str(stage)}
                if change is None:
                    del record["account"]
                installer.save(installer.RECORD, record)
                with patch.object(installer.pwd, "getpwnam", return_value=changed):
                    with self.assertRaisesRegex(RuntimeError, "account identity changed"):
                        installer.recover_all()
                self.key.assert_not_called()
                self.control.assert_not_called()
                self.user_rollback.assert_not_called()
                self.assertTrue(installer.RECORD.exists())
                self.assertTrue(installer.ACCOUNT_RECORD.exists())

    def test_committed_recovery_only_finishes_journal_cleanup(self):
        stage = self.base / "already-committed-stage"
        stage.mkdir()
        self.service.update(active=True, enabled="enabled")
        installer.save(installer.RECORD, {"phase": "committed", "stage": str(stage)})
        installer.save(installer.ACCOUNT_RECORD, {"phase": "applied"})
        installer.recover_all()
        self.assertEqual(self.events, ["account-finish"])
        self.assertTrue(self.service["active"])
        self.assertFalse(stage.exists())
        self.assertFalse(installer.RECORD.exists())
        self.assertFalse(installer.ACCOUNT_RECORD.exists())

    def test_setup_does_not_enter_transaction_before_review_returns(self):
        self.patch(installer, "defaults", return_value=self.settings)
        self.patch(installer, "dialog", side_effect=Navigation("cancel"))
        apply = self.patch(installer, "run_candidate")
        with self.assertRaises(Navigation):
            installer.setup(self.args, RecordingUI())
        apply.assert_not_called()
        self.user_apply.assert_not_called()
        self.control.assert_not_called()

    def test_windows_login_screen_requires_explicit_confirmation(self):
        ui = RecordingUI(confirmed=False)
        settings = replace(self.settings, address="192.0.2.10", destination="server.example", terminal="windows")
        installer.final_pages(ui, {"settings": settings, "pins": self.pins, "takeover": False, "checked": False})
        page = "\n".join(ui.pages[1][2])
        self.assertIn("Connect-HotStone -Setup @'\nSERVER server.example\nPORT 2223\nUSER testuser", page)
        self.assertIn("LOGIN " + self.pins["client"] + "\nHOST " + self.pins["host_public"].split()[1], page)
        self.assertIn(self.pins["host"], page)
        self.assertNotIn("ProcessStartInfo", page)
        self.assertIn("PC login: not yet confirmed", "\n".join(ui.pages[-1][2]))
        self.control.assert_not_called()

    def test_final_page_does_not_claim_unconfirmed_pc_login_or_switch(self):
        ui = RecordingUI(confirmed=False)
        settings = replace(self.settings, address="192.0.2.10", destination="server.example", ssh_policy="deactivate")
        installer.save(installer.setup_switch.REQUEST, {"client": self.pins["client"]})
        installer.final_pages(ui, {"settings": settings, "pins": self.pins, "takeover": True, "checked": False})
        final = "\n".join(ui.pages[-1][2])
        self.assertIn("PC login: not yet confirmed", final)
        self.assertIn("switch prepared, not yet performed", final)
        self.assertNotIn("switch confirmed", final)
        self.control.assert_not_called()

    def test_final_page_reports_pending_handover_without_confirming_it(self):
        ui = RecordingUI(confirmed=True)
        settings = replace(self.settings, address="192.0.2.10", destination="server.example", ssh_policy="deactivate")
        installer.save(installer.setup_switch.PENDING, {"pending": True})
        installer.final_pages(ui, {"settings": settings, "pins": self.pins, "takeover": True, "checked": False})
        final = "\n".join(ui.pages[-1][2])
        self.assertIn("confirmation is pending", final)
        self.assertNotIn("switch confirmed", final)
        self.assertTrue(installer.setup_switch.PENDING.exists())
        self.control.assert_not_called()

    def test_check_cli_with_pending_account_journal_never_rolls_back_account(self):
        installer.save(installer.ACCOUNT_RECORD, {"phase": "applied"})
        installer.write(installer.CONFIG, self.settings.dump())
        self.patch(installer, "setup", return_value={"checked": True, "settings": self.settings,
                                                     "pins": self.pins, "takeover": False})
        self.patch(installer, "Execution", return_value=self.execution)
        self.patch(installer, "lock", return_value=nullcontext())
        self.patch(installer.os, "getuid", return_value=0)
        self.patch(installer.os, "umask", return_value=0o022)
        self.patch(installer.signal, "signal", return_value=None)
        is_dir = Path.is_dir
        self.patch(Path, "is_dir", new=lambda path: True if str(path) == "/run/systemd/system" else is_dir(path))
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("SYSTEMD_OFFLINE", None)
            os.environ.pop("DPKG_ROOT", None)
            installer.main(["--check", "--config", str(installer.CONFIG), "--lang", "en"])
        self.user_rollback.assert_not_called()
        self.assertTrue(installer.ACCOUNT_RECORD.exists())

    def test_completed_cli_result_survives_lost_stdout_and_stderr(self):
        self.patch(installer, 'setup', return_value={'checked': False, 'settings': self.settings,
            'pins': self.pins, 'takeover': False})
        self.patch(installer, 'login_test', side_effect=OSError(errno.EIO, 'terminal disconnected'))
        self.patch(installer, 'Execution', return_value=self.execution)
        self.patch(installer, 'lock', return_value=nullcontext())
        self.patch(installer.os, 'getuid', return_value=0)
        self.patch(installer.os, 'umask', return_value=0o022)
        self.patch(installer.signal, 'signal', return_value=None)
        is_dir = Path.is_dir
        self.patch(Path, 'is_dir', new=lambda path: True if str(path) == '/run/systemd/system' else is_dir(path))
        with patch.dict(os.environ, {}, clear=False), patch('builtins.print', side_effect=OSError(errno.EIO, 'output gone')):
            os.environ.pop('SYSTEMD_OFFLINE', None)
            os.environ.pop('DPKG_ROOT', None)
            result = installer.main(['--apply', '--lang', 'en'])
        self.assertEqual(result, 0)
        self.assertTrue(self.execution.terminal_lost)
        self.assertIn('Setup/check completed', self.execution.text())
        self.user_rollback.assert_not_called()

    def test_native_terminal_driver_failure_cannot_prevent_recovery(self):
        with patch.object(installer, 'phase', side_effect=termios.error(errno.EIO, 'tty gone')), \
             patch.object(installer, '_recover') as restore:
            installer.recover()
        restore.assert_called_once_with()




class RestartInstructions(unittest.TestCase):
    def test_recovery_in_both_languages_and_entry_points(self):
        previous = installer.get_language()
        self.addCleanup(installer.set_language, previous)
        for lang, window, interrupt in (("en", "Window", "Ctrl+C"), ("de", "Fenster", "Strg+C")):
            installer.set_language(lang)
            for bundle in (True, False):
                with self.subTest(lang=lang, bundle=bundle):
                    lines = installer.wizard_restart(bundle).strip().splitlines()
                    self.assertIn(window + " A", lines[0])
                    self.assertIn("Debian", lines[1])
                    self.assertIn(window + " B", lines[2])
                    self.assertIn("PowerShell", lines[2])
                    self.assertIn(interrupt, lines[3])
                    self.assertIn(window + " A", lines[4])
                    self.assertEqual(lines[-2], "")
                    self.assertEqual(lines[-1], "sh ./install.sh --lang " + lang
                                     if bundle else "sudo hotstone-login-setup")


if __name__ == "__main__":
    unittest.main()
