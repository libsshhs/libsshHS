"""Package lifecycle guards with private locks/files and no real services."""
import fcntl
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SOURCE / "src" / "hotstone-login"))
import setup_recovery_package as lifecycle


class PackageRemovalTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.state = self.root / "state"
        self.state.mkdir()
        self.lock = self.root / "setup.lock"
        self.systemd = self.root / "systemd"
        self.systemd.mkdir()
        self.calls = []
        self.failure = None
        for name, value in (("STATE", self.state), ("LOCK", self.lock), ("SYSTEMD", self.systemd),
                            ("OWNER", os.getuid()), ("_ctl", self.ctl)):
            context = patch.object(lifecycle, name, value)
            context.start()
            self.addCleanup(context.stop)
        self.environ = patch.dict(os.environ, {}, clear=True)
        self.environ.start()
        self.addCleanup(self.environ.stop)
        self.access = patch.object(lifecycle, 'require_independent_access', return_value={'kind': 'openssh'}).start()
        self.addCleanup(patch.stopall)

    def ctl(self, *args):
        self.calls.append(args)
        if args == self.failure:
            return subprocess.CompletedProcess(args, 1, "", "test failure")
        return subprocess.CompletedProcess(args, 0, "loaded\n" if args[0] == "show" else "", "")

    def test_pending_handover_blocks_before_any_service_action(self):
        (self.state / "openssh-pending.json").write_text("{}")
        with self.assertRaisesRegex(RuntimeError, "handover is pending"):
            lifecycle.remove()
        self.assertEqual(self.calls, [])

    def test_dangling_pending_link_also_blocks(self):
        (self.state / "openssh-pending.json").symlink_to(self.root / "missing")
        with self.assertRaisesRegex(RuntimeError, "handover is pending"):
            lifecycle.remove()
        self.assertEqual(self.calls, [])

    def test_interrupted_setup_requires_recovery_before_external_remove(self):
        for name in ("installation-pending.json", "account-pending.json"):
            path = self.state / name
            path.write_text("{}")
            with self.assertRaisesRegex(RuntimeError, "interrupted"):
                lifecycle.remove()
            path.unlink()
        self.assertEqual(self.calls, [])

    def test_remove_stops_owned_listener_without_touching_openssh_or_session_scopes(self):
        secret = self.state / "host_ed25519"
        secret.write_text("private-test-marker")
        lifecycle.remove()
        self.assertIn(("stop", "hotstone-login.socket"), self.calls)
        self.assertIn(("stop", "hotstone-login.service"), self.calls)
        self.assertIn(("disable", "hotstone-login.service"), self.calls)
        self.assertIn(("stop", "hotstone-login-restore-openssh.timer"), self.calls)
        self.assertIn(("disable", "hotstone-login-restore-openssh.service"), self.calls)
        self.assertFalse(any("ssh.service" in args or any("scope" in item or "@" in item for item in args) for args in self.calls))
        self.assertEqual(secret.read_text(), "private-test-marker")
        self.access.assert_called_once_with(action='removal')

    def test_missing_independent_access_blocks_before_any_service_action(self):
        self.access.side_effect = PermissionError('No independent administrative access')
        with self.assertRaisesRegex(PermissionError, 'independent'):
            lifecycle.remove()
        self.assertEqual(self.calls, [])

    def test_slash_dpkg_root_is_live_and_still_requires_independent_access(self):
        self.access.side_effect = PermissionError('No independent administrative access')
        with patch.dict(os.environ, {'DPKG_ROOT': '/'}), self.assertRaises(PermissionError):
            lifecycle.remove()
        self.assertEqual(self.calls, [])

    def fresh_rollback_record(self):
        self.state.chmod(0o700)
        stage = self.root / 'hotstone-setup-fixture'; stage.mkdir(mode=0o711)
        value = {'schema': 3, 'mode': 'start', 'stage': str(stage),
                 'service': {'active': False, 'enabled': 'disabled'},
                 'socket': {'active': False, 'enabled': 'disabled'},
                 'packages': [['hotstone-login', ''], ['libsshhs-server1', '']]}
        path = self.state / 'installation-pending.json'
        path.write_text(json.dumps(value)); path.chmod(0o600)
        return path, value

    def test_only_ancestor_locked_uncommitted_first_install_can_roll_back_without_new_consent(self):
        self.fresh_rollback_record()
        self.access.side_effect = PermissionError('no independent access')
        with self.lock.open('w') as stream:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with patch.object(lifecycle, '_ancestor_owns_lock', return_value=True):
                lifecycle.remove()
        self.access.assert_not_called()
        self.assertIn(('stop', 'hotstone-login.service'), self.calls)

    def test_fresh_journal_without_real_inherited_flock_is_not_a_bypass(self):
        self.fresh_rollback_record()
        self.assertFalse(lifecycle._fresh_install_rollback(False))
        with self.assertRaisesRegex(RuntimeError, 'interrupted'):
            lifecycle.remove()
        self.assertEqual(self.calls, [])

    def test_legacy_replacement_committed_and_previous_version_journals_do_not_bypass(self):
        path, value = self.fresh_rollback_record()
        for change in ({'schema': 2}, {'mode': 'replace'}, {'phase': 'committed'},
                       {'packages': [['hotstone-login', '0.1.0~preview.3-1']]},
                       {'service': {'active': True, 'enabled': 'enabled'}}):
            path.write_text(json.dumps({**value, **change}))
            with self.subTest(change=change):
                self.assertFalse(lifecycle._fresh_install_rollback(True))

    def test_untrusted_or_symlinked_first_install_journal_does_not_bypass(self):
        path, value = self.fresh_rollback_record()
        path.chmod(0o644)
        self.assertFalse(lifecycle._fresh_install_rollback(True))
        path.unlink(); path.symlink_to(self.root / 'missing')
        self.assertFalse(lifecycle._fresh_install_rollback(True))

    def test_service_stop_failure_aborts_removal(self):
        self.failure = ("stop", "hotstone-login.socket")
        with self.assertRaisesRegex(RuntimeError, "test failure"):
            lifecycle.remove()
        self.assertNotIn(("stop", "hotstone-login.service"), self.calls)

    def test_missing_units_are_idempotent(self):
        with patch.object(lifecycle, "_ctl", return_value=subprocess.CompletedProcess([], 0, "not-found\n", "")) as call:
            lifecycle.remove()
        self.assertTrue(all(entry.args[0] == "show" for entry in call.call_args_list))

    def test_offline_root_does_not_change_live_services(self):
        with patch.dict(os.environ, {"DPKG_ROOT": "/some/offline/root"}):
            lifecycle.remove()
        self.assertEqual(self.calls, [])

    def test_foreign_setup_lock_blocks_removal(self):
        with self.lock.open("w") as stream:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with patch.object(lifecycle, "_ancestor_owns_lock", return_value=False), self.assertRaisesRegex(RuntimeError, "setup is active"):
                lifecycle.remove()
        self.assertEqual(self.calls, [])

    def test_substituted_lock_symlink_is_rejected(self):
        other = self.root / "other"
        other.write_text("unchanged")
        self.lock.symlink_to(other)
        with self.assertRaises(OSError):
            lifecycle.remove()
        self.assertEqual(other.read_text(), "unchanged")

    def test_parent_owned_kernel_flock_does_not_deadlock_installer_rollback(self):
        # Execute a temporary helper copy under this ordinary test UID. The real
        # kernel lock record and process ancestry are used, not a bypass variable.
        script = (SOURCE / "src/hotstone-login/setup_recovery_package.py").read_text()
        script = script.replace('STATE = Path("/var/lib/hotstone-login")', f'STATE = Path({str(self.state)!r})')
        script = script.replace('LOCK = Path("/run/hotstone-login-setup.lock")', f'LOCK = Path({str(self.lock)!r})')
        script = script.replace('SYSTEMD = Path("/run/systemd/system")', f'SYSTEMD = Path({str(self.root / "offline")!r})')
        script = script.replace('OWNER = 0', f'OWNER = {os.getuid()}')
        path = self.root / "helper.py"
        path.write_text(script)
        (self.state / "installation-pending.json").write_text("{}")
        with self.lock.open("w") as stream:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
            result = subprocess.run([sys.executable, "-I", "-B", str(path), "--remove"], capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((self.state / "installation-pending.json").exists())


class HookTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.state = self.root / "var/lib/hotstone-login"
        self.state.mkdir(parents=True)
        (self.root / "run").mkdir()

    def run_hook(self, name, action, *, transform=False):
        script = (SOURCE / "packaging/DEBIAN" / name).read_text()
        env = {"DPKG_ROOT": str(self.root), "PATH": "/usr/bin:/bin"}
        if transform:
            # Only temporary test copies change roots/UID. The supplied package
            # hooks contain fixed production paths and no configurable bypass.
            script = script.replace("'/var/lib/hotstone-login'", repr(str(self.state)))
            script = script.replace("'/etc/systemd/system'", repr(str(self.root / "etc/systemd/system")))
            script = script.replace("'/run/hotstone-login-setup.lock'", repr(str(self.root / "run/hotstone-login-setup.lock")))
            script = script.replace("owner = 0", f"owner = {os.getuid()}")
            script = script.replace("for parent in path.parents:\n", f"for parent in path.parents:\n            if parent == Path({str(self.root.parent)!r}):\n                break\n")
            script = script.replace("[ -d /run/systemd/system ]", f"[ -d '{self.root}/absent-systemd' ]")
            env.pop("DPKG_ROOT")
        hook = self.root / name
        hook.write_text(script)
        return subprocess.run(["/bin/sh", str(hook), action], capture_output=True, text=True, env=env, timeout=5)

    def test_upgrade_and_remove_hooks_block_even_a_malformed_pending_journal(self):
        pending = self.state / "openssh-pending.json"
        pending.write_text("not-json")
        for name, action in (("preinst", "install"), ("preinst", "upgrade"), ("prerm", "upgrade"), ("prerm", "remove")):
            with self.subTest(name=name, action=action):
                result = self.run_hook(name, action)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("--rollback-openssh", result.stderr)
        self.assertEqual(pending.read_text(), "not-json")

    def test_preinst_creates_private_durable_package_marker(self):
        for action in ("install", "upgrade", "abort-upgrade"):
            self.assertEqual(self.run_hook("preinst", action).returncode, 0)
        marker = self.state / "package-changing"
        self.assertEqual(list(self.state.iterdir()), [marker])
        self.assertEqual(marker.stat().st_mode & 0o777, 0o600)
        self.assertIn("configuration is incomplete", marker.read_text())

    def test_preinst_can_share_its_installer_ancestor_lock(self):
        lock = self.root / "run/hotstone-login-setup.lock"
        with lock.open("w") as stream:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
            result = self.run_hook("preinst", "install")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((self.state / "package-changing").exists())

    def test_preinst_refuses_a_lock_owned_by_an_unrelated_process(self):
        lock = self.root / "run/hotstone-login-setup.lock"
        code = "import fcntl,sys; f=open(sys.argv[1],'w'); fcntl.flock(f,fcntl.LOCK_EX); print('ready',flush=True); sys.stdin.read(1)"
        process = subprocess.Popen([sys.executable, "-I", "-B", "-c", code, str(lock)],
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        try:
            self.assertEqual(process.stdout.readline().strip(), "ready")
            result = self.run_hook("preinst", "upgrade")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("setup is active", result.stderr)
            self.assertFalse((self.state / "package-changing").exists())
        finally:
            process.communicate("x", timeout=5)

    def test_offline_remove_does_not_call_host_guard(self):
        self.assertEqual(self.run_hook("prerm", "remove").returncode, 0)

    def test_purge_removes_only_managed_dropins_and_completed_records(self):
        unit = self.root / "etc/systemd/system"
        managed = unit / "hotstone-login.socket.d/listen.conf"
        broker = unit / "hotstone-login.service.d/broker.conf"
        unmanaged = unit / "hotstone-login.service.d/account.conf"
        for file in (managed, broker, unmanaged):
            file.parent.mkdir(parents=True, exist_ok=True)
        managed.write_text("# Managed by HotStone setup\n[Socket]\nListenStream=2222\n")
        broker.write_text("# Managed by HotStone setup\n[Service]\nExecStart=/managed/fixture\n")
        unmanaged.write_text("# Admin-owned configuration\n[Service]\nNice=1\n")
        secret = self.state / "host_ed25519"
        secret.write_text("private-test-marker")
        result = self.state / "openssh-result.json"
        result.write_text(json.dumps({"outcome": "restored"}))
        completed = self.run_hook("postrm", "purge", transform=True)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertFalse(managed.exists())
        self.assertFalse(broker.exists())
        self.assertTrue(unmanaged.exists())
        self.assertFalse(result.exists())
        self.assertEqual(secret.read_text(), "private-test-marker")

    def test_purge_refuses_pending_recovery_without_deleting_anything(self):
        pending = self.state / "openssh-pending.json"
        pending.write_text("{}")
        completed = self.run_hook("postrm", "purge", transform=True)
        self.assertNotEqual(completed.returncode, 0)
        self.assertTrue(pending.exists())


if __name__ == "__main__":
    unittest.main()
