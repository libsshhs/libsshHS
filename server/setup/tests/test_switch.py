"""OpenSSH handover tests with fake systemd state and fixture /proc trees."""
from contextlib import contextmanager, redirect_stdout, nullcontext
from copy import deepcopy
import io
import ipaddress
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src" / "hotstone-login"))
from setup_config import SOCKET
import setup_switch as switch
from setup_switch import session as real_session
from setup_i18n import set_language
from evidence_fixture import EvidenceFixture


class FakeExecution:
    def __init__(self):
        self.recovering = False
        self.cancel_pending = True

    @contextmanager
    def recovery(self):
        previous = self.recovering
        self.recovering = True
        try:
            yield
        finally:
            self.recovering = previous


class FakeSystemd:
    def __init__(self):
        self.states = {
            "ssh.service": {"enabled": "enabled", "active": True},
            "ssh.socket": {"enabled": "enabled", "active": True},
            SOCKET: {"enabled": "enabled", "active": True},
            switch.SERVICE: {"enabled": "enabled", "active": True},
            switch.RESTORE: {"enabled": "disabled", "active": False},
            switch.TIMER: {"enabled": "static", "active": False},
        }
        self.trace = []
        self.unsupported = set()
        self.extra = []
        self.failure = None
        self.failed = False
        self.timer_starts = 0
        self.timer_inactive_after = None
        self.restore_failure = None
        self.execution = None
        self.plan = {"fixture": "trusted snapshot"}

    def ctl(self, *args, **kwargs):
        self.trace.append(args)
        if self.failure == args and not self.failed:
            self.failed = True
            raise RuntimeError("Simulated systemd failure")
        action, unit = args[0], args[-1]
        state = self.states[unit]
        if action == "is-enabled":
            return state["enabled"]
        if action == "is-active":
            return "active" if state["active"] else "inactive"
        if action == "enable":
            state["enabled"] = "enabled-runtime" if "--runtime" in args else "enabled"
        elif action == "disable":
            state["enabled"] = "disabled"
        elif action in ("start", "restart"):
            state["active"] = True
            if unit == switch.TIMER:
                self.timer_starts += 1
                if self.timer_inactive_after == self.timer_starts:
                    state["active"] = False
        elif action == "stop":
            state["active"] = False
        else:
            raise AssertionError("Unexpected systemctl: " + repr(args))
        return ""

    def unit_state(self, unit):
        return self.states[unit].copy()

    def restore(self, unit, before):
        if self.execution is not None and not self.execution.recovering:
            raise RuntimeError("Cancellation was not suppressed for recovery")
        self.trace.append(("restore", unit))
        if self.restore_failure == unit:
            raise RuntimeError("Simulated restoration failure")
        self.states[unit] = before.copy()

    def detect(self):
        self.trace.append(("detect",))
        result = []
        for unit in ("ssh.service", "ssh.socket", SOCKET):
            state = self.states[unit]
            result.append({"name": unit, "software": "HotStone" if unit == SOCKET else "OpenSSH",
                           "supported": unit not in self.unsupported and unit != SOCKET,
                           "enabled": state["enabled"] in ("enabled", "enabled-runtime"),
                           "active": state["active"]})
        return {"services": result + deepcopy(self.extra)}

    def capture(self, states):
        return self.plan.copy()

    def verify_plan(self, plan, states):
        self.trace.append(("verify-plan",))
        if plan != self.plan or self.unsupported.intersection(states):
            raise ValueError("Definition changed from trusted snapshot")

    def prepare_restore(self, plan, states):
        if plan != self.plan:
            raise ValueError("Invalid fixture recovery plan")
        self.trace.append(("prepare-restore",))
        self.unsupported.difference_update(states)
        return {"definitions_restored": True}


class HandoverTests(unittest.TestCase):
    def setUp(self):
        set_language("en")
        self.addCleanup(set_language, "en")
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.system = FakeSystemd()
        self.now = {"boot": "boot-one", "usec": 2000}
        self.settings = SimpleNamespace(user="alice", autostart=True)
        self.pending = self.base / "pending.json"
        self.request = self.base / "request.json"
        self.result = self.base / "result.json"
        for name, value in (("PENDING", self.pending), ("REQUEST", self.request), ("RESULT", self.result),
                            ("ctl", self.system.ctl), ("unit_state", self.system.unit_state),
                            ("restore_unit", self.system.restore), ("detect_ssh", self.system.detect),
                            ("capture_recovery", self.system.capture), ("verify_current", self.system.verify_plan),
                            ("prepare_restore", self.system.prepare_restore),
                            ("read_pending", lambda path: json.loads(path.read_text())),
                            ("stamp", lambda: self.now.copy()), ("active", lambda: self.system.execution)):
            context = patch.object(switch, name, value)
            context.start()
            self.addCleanup(context.stop)
        self.session = patch.object(switch, "session", return_value="a" * 32).start()
        self.addCleanup(patch.stopall)
        patch.object(switch.Settings, "load", return_value=self.settings).start()
        self.connection = patch.object(switch, "connection").start()
        patch.object(switch, "_host_public", return_value="root-owned-host-public-key").start()
        patch.object(switch, "status").start()
        self.barrier = patch.object(switch, 'handover_barrier', side_effect=nullcontext).start()
        def read_status(*args, **kwargs):
            if not self.system.states[switch.SERVICE]['active']:
                raise RuntimeError('No active managed listener')
            return {'pid': 123, 'config_sha256': 'fixture'}
        patch.object(switch, 'read_status', side_effect=read_status).start()
        self.output = io.StringIO()
        context = redirect_stdout(self.output)
        context.__enter__()
        self.addCleanup(context.__exit__, None, None, None)
        self.request.write_text(json.dumps({"boot": "boot-one", "usec": 1000, "client": "pin"}))

    def prepare_switch(self):
        before = {name: self.system.unit_state(name) for name in switch.OPENSSH}
        switch.switch()
        return before

    def assert_restored(self, before):
        for name, state in before.items():
            self.assertEqual(self.system.states[name], state)

    def test_timer_and_reboot_recovery_armed_before_socket_then_service_stop(self):
        before = self.prepare_switch()
        trace = self.system.trace
        arm = trace.index(("enable", switch.RESTORE))
        timer = trace.index(("restart", switch.TIMER))
        socket_stop = trace.index(("stop", "ssh.socket"))
        service_stop = trace.index(("stop", "ssh.service"))
        self.assertLess(arm, timer)
        self.assertLess(timer, socket_stop)
        self.assertLess(socket_stop, service_stop)
        state = json.loads(self.pending.read_text())
        self.assertEqual(state["units"], before)
        self.assertEqual(state["first"], "a" * 32)
        self.assertTrue(self.system.states[switch.TIMER]["active"])
        self.assertEqual(self.system.states[switch.RESTORE]["enabled"], "enabled")
        self.assertFalse(self.request.exists())
        self.assertEqual(trace.count(("detect",)), 2)

    def test_pending_journal_is_written_before_recovery_is_armed(self):
        original = self.system.ctl
        def guarded(*args, **kwargs):
            if args == ("enable", switch.RESTORE):
                self.assertTrue(self.pending.exists())
                self.assertTrue(json.loads(self.pending.read_text())["units"])
            return original(*args, **kwargs)
        with patch.object(switch, "ctl", guarded):
            self.prepare_switch()

    def test_package_barrier_failure_prevents_snapshot_and_shutdown(self):
        self.barrier.side_effect = RuntimeError('A package transaction is already running')
        with patch.object(switch, 'capture_recovery') as capture, self.assertRaisesRegex(RuntimeError, 'package transaction'):
            switch.switch()
        capture.assert_not_called()
        self.assertFalse(self.pending.exists())
        self.assertFalse(any(args[0] in ('stop', 'disable') for args in self.system.trace))

    def test_package_barrier_covers_snapshot_pending_and_shutdown(self):
        entered = {'active': False}
        @contextmanager
        def barrier():
            entered['active'] = True
            try: yield
            finally: entered['active'] = False
        original_capture, original_ctl = self.system.capture, self.system.ctl
        def capture(states):
            self.assertTrue(entered['active'])
            return original_capture(states)
        def ctl(*args, **kwargs):
            if args[0] in ('stop', 'disable') and args[-1] in switch.OPENSSH:
                self.assertTrue(entered['active'])
                self.assertTrue(self.pending.exists())
            return original_ctl(*args, **kwargs)
        with patch.object(switch, 'handover_barrier', side_effect=barrier), patch.object(switch, 'capture_recovery', side_effect=capture), patch.object(switch, 'ctl', side_effect=ctl):
            self.prepare_switch()
        self.assertFalse(entered['active'])

    def test_lost_terminal_does_not_prevent_complete_rollback(self):
        before = self.prepare_switch()
        with patch('builtins.print', side_effect=OSError(5, 'terminal disconnected')), patch.object(switch, 'status', side_effect=OSError(5, 'terminal disconnected')):
            switch.rollback()
        self.assert_restored(before)
        self.assertFalse(self.pending.exists())
        self.assertEqual(json.loads(self.result.read_text())['outcome'], 'restored')

    def test_lost_terminal_does_not_hide_critical_recovery_state_failure(self):
        self.prepare_switch()
        with patch('builtins.print', side_effect=OSError(5, 'terminal disconnected')), patch.object(switch, 'save', side_effect=OSError(28, 'no space')), self.assertRaisesRegex(OSError, 'no space'):
            switch.rollback()
        self.assertTrue(self.pending.exists())
        self.assertTrue(self.system.states[switch.TIMER]['active'])

    def test_same_connection_cannot_confirm(self):
        self.prepare_switch()
        with self.assertRaisesRegex(ValueError, "second fresh"):
            switch.confirm()
        self.assertTrue(self.pending.exists())
        self.assertTrue(self.system.states[switch.TIMER]["active"])

    def test_second_fresh_connection_confirms_and_disarms_recovery(self):
        self.prepare_switch()
        self.session.return_value = "b" * 32
        switch.confirm()
        self.assertFalse(self.pending.exists())
        self.assertEqual(json.loads(self.result.read_text())["outcome"], "confirmed")
        self.assertFalse(self.system.states[switch.TIMER]["active"])
        self.assertEqual(self.system.states[switch.RESTORE]["enabled"], "disabled")
        for unit in switch.OPENSSH:
            self.assertEqual(self.system.states[unit], {"active": False, "enabled": "disabled"})

    def test_real_private_monitors_require_two_connections_before_disarming_recovery(self):
        fixture = EvidenceFixture(self.base / "authenticated-runtime")
        self.now.update(boot=fixture.boot, usec=3000)
        self.request.write_text(json.dumps({"boot": fixture.boot, "usec": 1000, "client": "pin"}))
        original = self.system.ctl
        def ctl(*args, **kwargs):
            if args[:2] == ("show", switch.SERVICE):
                return "\n".join(key + "=" + value for key, value in fixture.service.items())
            return original(*args, **kwargs)
        with fixture.patches(), patch.object(switch, "PROC", fixture.proc), patch.object(switch.os, "getpid", return_value=50), \
                patch.object(switch, "ctl", side_effect=ctl), patch.object(switch, "session", real_session), \
                patch.object(switch, "local_addresses", return_value=set()):
            switch.switch()
            self.assertEqual(json.loads(self.pending.read_text())["first"], fixture.value["connection"])
            fixture.process(41, 30)
            fixture.record(pid=41)
            fixture.process(45, 41, uid=1000)
            with self.assertRaisesRegex(ValueError, "predates"):
                switch.confirm()
            self.assertTrue(self.pending.exists())
            self.assertTrue(self.system.states[switch.TIMER]["active"])
            fixture.record(pid=41, connection="dddddddddddd4ddd8ddddddddddddddd", usec=4000)
            self.now["usec"] = 5000
            switch.confirm()
        self.assertFalse(self.pending.exists())
        self.assertFalse(self.system.states[switch.TIMER]["active"])
        self.assertEqual(json.loads(self.result.read_text())["outcome"], "confirmed")

    def test_expired_confirmation_restores_even_before_session_validation(self):
        before = self.prepare_switch()
        self.now["usec"] += 300_000_000
        self.session.side_effect = AssertionError("Expired state should restore before validating a session")
        with self.assertRaisesRegex(ValueError, "expired"):
            switch.confirm()
        self.assert_restored(before)
        self.assertEqual(json.loads(self.result.read_text())["outcome"], "restored")
        self.assertFalse(self.pending.exists())

    def test_reboot_restores_previous_openssh_state(self):
        before = self.prepare_switch()
        self.now.update(boot="different-boot", usec=10)
        with self.assertRaisesRegex(ValueError, "rebooted"):
            switch.confirm()
        self.assert_restored(before)
        self.assertFalse(self.pending.exists())

    def test_deadline_expiring_during_local_snapshot_check_restores(self):
        before = self.prepare_switch()
        self.session.return_value = "b" * 32
        original = self.system.verify_plan
        def delayed_check(*args):
            self.now["usec"] = 300_002_000
            return original(*args)
        with patch.object(switch, "verify_current", delayed_check), self.assertRaisesRegex(ValueError, "during verification"):
            switch.confirm()
        self.assert_restored(before)
        self.assertEqual(json.loads(self.result.read_text())["outcome"], "restored")

    def test_restore_occurs_before_timer_is_disarmed(self):
        before = self.prepare_switch()
        self.system.trace.clear()
        switch.rollback()
        trace = self.system.trace
        self.assertLess(trace.index(("restore", "ssh.socket")), trace.index(("stop", switch.TIMER)))
        self.assertLess(trace.index(("restore", "ssh.service")), trace.index(("disable", switch.RESTORE)))
        self.assert_restored(before)

    def test_first_timer_failure_never_stops_openssh(self):
        before = {unit: self.system.unit_state(unit) for unit in switch.OPENSSH}
        self.system.timer_inactive_after = 1
        with self.assertRaisesRegex(RuntimeError, "timer"):
            switch.switch()
        self.assert_restored(before)
        self.assertNotIn(("stop", "ssh.service"), self.system.trace)
        self.assertNotIn(("stop", "ssh.socket"), self.system.trace)
        self.assertFalse(self.pending.exists())

    def test_second_timer_failure_restores_after_stop(self):
        before = {unit: self.system.unit_state(unit) for unit in switch.OPENSSH}
        self.system.timer_inactive_after = 2
        with self.assertRaisesRegex(RuntimeError, "timer"):
            switch.switch()
        self.assert_restored(before)
        self.assertIn(("stop", "ssh.service"), self.system.trace)
        self.assertFalse(self.pending.exists())

    def test_stop_failure_restores_already_disabled_units(self):
        before = {unit: self.system.unit_state(unit) for unit in switch.OPENSSH}
        self.system.failure = ("stop", "ssh.service")
        with self.assertRaises(RuntimeError):
            switch.switch()
        self.assert_restored(before)
        self.assertFalse(self.pending.exists())

    def test_restore_failure_keeps_pending_and_recovery_armed(self):
        self.prepare_switch()
        self.system.restore_failure = "ssh.service"
        with self.assertRaises(RuntimeError):
            switch.rollback()
        self.assertTrue(self.pending.exists())
        self.assertFalse(self.result.exists())
        self.assertTrue(self.system.states[switch.TIMER]["active"])
        self.assertEqual(self.system.states[switch.RESTORE]["enabled"], "enabled")

    def test_cancelled_execution_cannot_cancel_rollback(self):
        before = self.prepare_switch()
        self.system.execution = FakeExecution()
        switch.rollback()
        self.assert_restored(before)
        self.assertFalse(self.system.execution.recovering)
        self.assertTrue(self.system.execution.cancel_pending)

    def test_helpers_survive_shutdown_and_rollback_without_unit_operations(self):
        self.system.extra = [
            {"name": "sshd-keygen.service", "preserved": "host-keys", "enabled": True},
            {"name": "sshd-unix-local.socket", "preserved": "local-unix", "active": True},
        ]
        before = self.prepare_switch()
        self.assertEqual(json.loads(self.pending.read_text())["units"], before)
        switch.rollback()
        self.assert_restored(before)
        for extra in self.system.extra:
            self.assertFalse(any(extra["name"] in op for op in self.system.trace))

    def test_custom_or_dropin_openssh_unit_never_stopped(self):
        self.system.unsupported.add("ssh.service")
        with self.assertRaisesRegex(ValueError, "custom units"):
            switch.switch()
        self.assertNotIn(("stop", "ssh.service"), self.system.trace)
        self.assertNotIn(("stop", "ssh.socket"), self.system.trace)
        self.assertFalse(self.pending.exists())

    def test_foreign_active_ssh_service_is_never_stopped(self):
        for name in ("dropbear.service", "custom-ssh.service"):
            with self.subTest(name=name):
                self.system.extra = [{"name": name, "software": "unknown", "supported": False,
                                      "active": True, "enabled": False}]
                with self.assertRaises(ValueError):
                    switch.switch()
                self.assertFalse(any(call[0] in ("stop", "disable") for call in self.system.trace))
                self.system.trace.clear()

    def test_new_unknown_listener_before_confirmation_restores_original_access(self):
        before = self.prepare_switch()
        self.session.return_value = "b" * 32
        self.system.extra = [{"name": "new-ssh.socket", "software": "unknown", "active": True}]
        with self.assertRaisesRegex(ValueError, "new-ssh.socket"):
            switch.confirm()
        self.assert_restored(before)
        self.assertFalse(self.pending.exists())

    def test_unit_changed_during_arming_restores_snapshot_without_shutdown(self):
        original = self.system.ctl
        def changed(*args, **kwargs):
            result = original(*args, **kwargs)
            if args == ("restart", switch.TIMER):
                self.system.unsupported.add("ssh.service")
            return result
        with patch.object(switch, "ctl", changed), self.assertRaises(ValueError):
            switch.switch()
        self.assertNotIn(("stop", "ssh.service"), self.system.trace)
        self.assertNotIn(("stop", "ssh.socket"), self.system.trace)
        self.assertFalse(self.pending.exists())
        self.assertEqual(json.loads(self.result.read_text())["outcome"], "restored")

    def test_rollback_uses_stored_plan_even_if_package_detection_is_unavailable(self):
        before = self.prepare_switch()
        with patch.object(switch, "detect_ssh", side_effect=AssertionError("No dpkg during recovery")):
            switch.rollback()
        self.assert_restored(before)
        self.assertFalse(self.pending.exists())

    def test_late_dropin_is_recovered_before_previous_states_are_restored(self):
        before = self.prepare_switch()
        self.system.unsupported.add("ssh.service")
        self.system.trace.clear()
        switch.rollback()
        self.assert_restored(before)
        self.assertLess(self.system.trace.index(("prepare-restore",)), self.system.trace.index(("restore", "ssh.service")))
        self.assertFalse(self.pending.exists())

    def test_bad_snapshot_never_disarms_pending_recovery(self):
        self.prepare_switch()
        record = json.loads(self.pending.read_text())
        record["recovery"] = {"fixture": "tampered"}
        self.pending.write_text(json.dumps(record))
        self.system.trace.clear()
        with self.assertRaisesRegex(ValueError, "Invalid fixture"):
            switch.rollback()
        self.assertFalse(any(call[0] in ("restore", "stop", "disable") for call in self.system.trace))
        self.assertTrue(self.pending.exists())

    def test_rollback_does_not_touch_changed_or_unrelated_units(self):
        self.prepare_switch()
        state = json.loads(self.pending.read_text())
        state["units"]["foreign.service"] = {"active": True, "enabled": "enabled"}
        self.pending.write_text(json.dumps(state))
        self.system.trace.clear()
        with self.assertRaisesRegex(ValueError, "unrelated units"):
            switch.rollback()
        self.assertFalse(any(call[0] in ("restore", "stop", "disable") for call in self.system.trace))
        self.assertTrue(self.pending.exists())

    def test_corrupted_saved_unit_state_never_changes_services(self):
        self.prepare_switch()
        state = json.loads(self.pending.read_text())
        state["units"]["ssh.service"]["active"] = "false"
        self.pending.write_text(json.dumps(state))
        self.system.trace.clear()
        with self.assertRaisesRegex(ValueError, "states are invalid"):
            switch.rollback()
        self.assertFalse(any(call[0] in ("restore", "stop", "disable") for call in self.system.trace))
        self.assertTrue(self.pending.exists())

    def test_hotstone_failure_restores_openssh(self):
        before = self.prepare_switch()
        self.session.return_value = "b" * 32
        self.system.states[switch.SERVICE]["active"] = False
        with self.assertRaisesRegex(ValueError, "not active"):
            switch.confirm()
        self.assert_restored(before)

    def test_reactivated_openssh_restores_previous_state(self):
        before = self.prepare_switch()
        self.session.return_value = "b" * 32
        self.system.states["ssh.socket"]["active"] = True
        with self.assertRaisesRegex(ValueError, "reactivated"):
            switch.confirm()
        self.assert_restored(before)

    def test_runtime_enable_is_restored_exactly(self):
        self.system.states["ssh.socket"]["enabled"] = "enabled-runtime"
        before = self.prepare_switch()
        self.assertIn(("disable", "--runtime", "ssh.socket"), self.system.trace)
        switch.rollback()
        self.assert_restored(before)

    def test_no_prepared_request_does_not_change_units(self):
        self.request.unlink()
        with self.assertRaisesRegex(ValueError, "No handover"):
            switch.switch()
        self.assertEqual(self.system.trace, [])

    def test_missing_autostart_prevents_handover(self):
        self.settings.autostart = False
        with self.assertRaises(ValueError):
            switch.switch()
        self.assertFalse(self.pending.exists())
        self.assertFalse(any(call[0] in ("stop", "disable") for call in self.system.trace))

    def test_incomplete_package_configuration_prevents_handover(self):
        (self.base / "package-changing").write_text("pending")
        with self.assertRaisesRegex(RuntimeError, "package configuration"):
            switch.switch()
        self.assertFalse(self.pending.exists())
        self.assertFalse(any(call[0] in ("stop", "disable", "enable") for call in self.system.trace))

    def test_incomplete_native_package_prevents_handover(self):
        (self.base / "native-package-changing").write_text("pending")
        with self.assertRaisesRegex(RuntimeError, "package configuration"):
            switch.switch()
        self.assertFalse(self.pending.exists())
        self.assertFalse(any(call[0] in ("stop", "disable", "enable") for call in self.system.trace))

    def test_dangling_native_package_marker_does_not_allow_handover(self):
        (self.base / "native-package-changing").symlink_to(self.base / "absent-marker-target")
        with self.assertRaisesRegex(RuntimeError, "package configuration"):
            switch.switch()
        self.assertFalse(self.pending.exists())
        self.assertFalse(any(call[0] in ("stop", "disable", "enable") for call in self.system.trace))

    def test_package_marker_appearing_during_arming_rolls_back_without_shutdown(self):
        original = self.system.ctl
        def changed(*args, **kwargs):
            result = original(*args, **kwargs)
            if args == ("restart", switch.TIMER):
                (self.base / "package-changing").write_text("pending")
            return result
        with patch.object(switch, "ctl", changed), self.assertRaisesRegex(RuntimeError, "package configuration"):
            switch.switch()
        self.assertNotIn(("stop", "ssh.service"), self.system.trace)
        self.assertNotIn(("stop", "ssh.socket"), self.system.trace)
        self.assertFalse(self.pending.exists())

    def test_german_handover_messages(self):
        set_language("de")
        self.prepare_switch()
        self.assertIn("Neue Verbindung geprüft", self.output.getvalue())
        self.assertIn("fünf Minuten", self.output.getvalue())
        self.session.return_value = "b" * 32
        switch.confirm()
        self.assertIn("Neue HotStone-Verbindung bestätigt", self.output.getvalue())


class SessionTests(unittest.TestCase):
    def setUp(self):
        set_language("en")
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.fixture = EvidenceFixture(self.temp.name)
        self.proc = self.fixture.proc
        self.evidence_patches = self.fixture.patches()
        self.addCleanup(self.evidence_patches.close)
        self.settings = SimpleNamespace(user="alice")
        self.since = {"boot": self.fixture.boot, "usec": 1000}
        self.properties = self.fixture.service
        patchers = [patch.object(switch.os, "getpid", return_value=50),
                    patch.object(switch, "PROC", self.proc),
                    patch.object(switch, "ctl", side_effect=lambda *args: "\n".join(k + "=" + v for k, v in self.properties.items())),
                    patch.object(switch, "local_addresses", return_value={ipaddress.ip_address("192.0.2.10")}),
                    patch.object(switch, "_host_public", return_value="root-owned-host-public-key"),
                    patch.object(switch, "connection")]
        for patcher in patchers:
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_fresh_external_privileged_pam_ancestor_returns_connection_uuid(self):
        self.assertEqual(switch.session(self.since, self.settings, "confirm"), self.fixture.value['connection'])
        switch.ctl.assert_called_once_with("show", "hotstone-login.service", "-p", "LoadState", "-p", "ActiveState",
                                          "-p", "MainPID", "-p", "User", "-p", "InvocationID")

    def test_two_channels_in_one_authenticated_connection_are_not_two_logins(self):
        first = switch.session(self.since, self.settings, "switch-openssh")
        self.fixture.process(41, 30)
        self.fixture.record(pid=41)
        self.fixture.process(45, 41, uid=1000)
        second = switch.session(self.since, self.settings, "confirm")
        self.assertEqual(first, second)

    def test_distinct_authenticated_connections_have_distinct_ids_in_same_invocation(self):
        first = switch.session(self.since, self.settings, "switch-openssh")
        self.fixture.process(41, 30)
        self.fixture.record(pid=41, connection="dddddddddddd4ddd8ddddddddddddddd")
        self.fixture.process(45, 41, uid=1000)
        second = switch.session(self.since, self.settings, "confirm")
        self.assertNotEqual(first, second)

    def test_session_predating_step_is_rejected(self):
        self.fixture.record(usec=1000)
        with self.assertRaisesRegex(ValueError, "predates"):
            switch.session(self.since, self.settings, "confirm")

    def test_new_channel_cannot_refresh_an_old_connection_timestamp(self):
        self.fixture.process(41, 30, ticks=10000)
        self.fixture.record(pid=41, usec=1000, start_ticks=10000)
        self.fixture.process(45, 41, uid=1000)
        with self.assertRaisesRegex(ValueError, "predates"):
            switch.session(self.since, self.settings, "confirm")

    def test_loopback_ipv4_mapped_and_local_addresses_are_rejected(self):
        for peer in ("127.0.0.1", "::1", "::ffff:7f00:1", "192.0.2.10", "::ffff:c000:20a", "0.0.0.0", "224.0.0.1"):
            with self.subTest(peer=peer):
                self.fixture.record(peer=str(ipaddress.ip_address(peer)))
                with self.assertRaisesRegex(ValueError, "external"):
                    switch.session(self.since, self.settings, "confirm")

    def test_ssh_environment_alone_is_not_trusted(self):
        (self.fixture.directory / "40.json").unlink()
        (self.proc / "40/environ").write_bytes(b"REMOTE_ADDR=203.0.113.42\0")
        (self.proc / "40/cgroup").write_text("0::/system.slice/hotstone-login@23.service\n")
        with patch.dict("os.environ", {"SSH_CONNECTION": "203.0.113.42 50000 192.0.2.10 22",
                                      "INVOCATION_ID": self.properties["InvocationID"]}), self.assertRaises(PermissionError):
            switch.session(self.since, self.settings, "confirm")

    def test_wrong_service_user_or_mainpid_is_rejected(self):
        for key, value in (("MainPID", "999"), ("MainPID", "40"), ("User", "alice")):
            with self.subTest(key=key):
                old = self.properties[key]
                self.properties[key] = value
                with self.assertRaises(PermissionError):
                    switch.session(self.since, self.settings, "confirm")
                self.properties[key] = old

    def test_empty_malformed_or_wrong_invocation_id_is_rejected(self):
        for value in ("", "not-an-invocation", "f" * 32):
            with self.subTest(value=value):
                self.properties["InvocationID"] = value
                with self.assertRaises(PermissionError):
                    switch.session(self.since, self.settings, "confirm")

    def test_proc_disappearance_fails_closed(self):
        (self.proc / "40" / "stat").unlink()
        with self.assertRaises(PermissionError):
            switch.session(self.since, self.settings, "confirm")

    def test_wrong_login_account_uid_and_old_boot_fail_closed(self):
        for changes in ({"user": "mallory"}, {"uid": 1001}, {"boot": "99999999-2222-4333-8444-555555555555"},
                        {"start_ticks": 9000}, {"connection": "bad-nonce"}):
            with self.subTest(changes=changes):
                self.fixture.record(**changes)
                with self.assertRaises(PermissionError):
                    switch.session(self.since, self.settings, "confirm")

    def test_unrelated_root_record_cannot_authorize_current_terminal(self):
        self.fixture.process(45, 30, uid=1000)
        with self.assertRaises(PermissionError):
            switch.session(self.since, self.settings, "confirm")

    def test_error_guidance_receives_trusted_host_pin(self):
        (self.fixture.directory / "40.json").unlink()
        with self.assertRaises(PermissionError):
            switch.session({**self.since, "client": "expected-key"}, self.settings, "confirm")
        switch.connection.assert_called_once_with(self.settings, "confirm", "expected-key",
                                                  host_public="root-owned-host-public-key")


class HostPinTests(unittest.TestCase):
    def test_handover_pin_is_derived_from_trusted_private_identity(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from login_keys import public_line
        key = Ed25519PrivateKey.generate()
        with patch("server_keys.load_host", return_value=key) as load:
            self.assertEqual(switch._host_public(), public_line(key.public_key()).decode().strip())
        load.assert_called_once_with()

    def test_missing_or_untrusted_host_identity_produces_no_connection_command(self):
        with patch("server_keys.load_host", side_effect=PermissionError("untrusted host identity")), patch.object(switch, "connection") as command:
            with self.assertRaises(PermissionError):
                switch._connection(SimpleNamespace(user="alice"), "confirm", "pin")
        command.assert_not_called()


if __name__ == "__main__":
    unittest.main()
