"""Upgrade/downgrade seals and the native DEB's actual isolated guards."""
import ast
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SOURCE / 'src/hotstone-login'))
import runtime_identity as runtime
import installer

NATIVE_BYTES = b'libsshhs-server1 HotStone native package configuration is incomplete\n'


class PrermSealTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.lock = self.root / 'code.lock'
        self.marker = self.root / 'state/package-changing'
        self.native = self.root / 'state/native-package-changing'
        for name, value in (('OWNER', os.getuid()), ('CODE_LOCK', self.lock), ('PACKAGE_MARKER', self.marker)):
            context = patch.object(runtime, name, value)
            context.start(); self.addCleanup(context.stop)
        context = patch.object(runtime, 'require_stopped_units')
        context.start(); self.addCleanup(context.stop)

    def acquire(self):
        return runtime.RuntimeLease.acquire(path=self.lock, marker=self.marker,
            native_marker=self.native, owner=os.getuid())

    def test_completed_prerm_keeps_restart_blocked_after_exclusive_lock_is_released(self):
        runtime.require_package_change_safe()
        self.assertEqual(self.marker.read_bytes(), runtime.PACKAGE_MARKER_BYTES)
        self.assertEqual(self.marker.stat().st_mode & 0o777, 0o600)
        # A successor from an older release may not know the code lock. The
        # already installed v5 runtime still sees this durable start barrier.
        with self.assertRaisesRegex(RuntimeError, 'incomplete'):
            self.acquire()

    def test_running_runtime_is_refused_without_creating_a_marker(self):
        lease = self.acquire()
        try:
            with self.assertRaisesRegex(RuntimeError, 'running program code'):
                runtime.require_package_change_safe()
        finally:
            lease.close()
        self.assertFalse(self.marker.exists())

    def test_marker_write_failure_refuses_package_change(self):
        with patch.object(runtime, '_write_package_marker', side_effect=OSError(28, 'no marker space')):
            with self.assertRaises(OSError):
                runtime.require_package_change_safe()

    def test_native_marker_also_blocks_start_and_is_never_cleared_by_the_lease(self):
        self.native.parent.mkdir()
        self.native.write_bytes(NATIVE_BYTES)
        with self.assertRaisesRegex(RuntimeError, 'incomplete'):
            self.acquire()
        self.assertEqual(self.native.read_bytes(), NATIVE_BYTES)

    def test_native_dangling_marker_cannot_be_bypassed(self):
        self.native.parent.mkdir()
        self.native.symlink_to(self.root / 'missing')
        with self.assertRaisesRegex(RuntimeError, 'incomplete'):
            self.acquire()


class NativePackageTransitionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.run = self.root / 'run'; self.run.mkdir()
        self.state = self.root / 'var/lib/hotstone-login'; self.state.mkdir(parents=True, mode=0o700)
        self.systemd = self.run / 'systemd/system'; self.systemd.mkdir(parents=True)
        self.lock = self.run / 'hotstone-login-code.lock'
        self.marker = self.state / 'package-changing'
        self.native = self.state / 'native-package-changing'
        self.units = self.root / 'units.json'; self.units.write_text('{}')
        self.systemctl = self.root / 'systemctl'
        self.systemctl.write_text('#!' + sys.executable + '\n' +
            'import json,sys\nfrom pathlib import Path\n' +
            f'data=json.loads(Path({str(self.units)!r}).read_text())\n' +
            "if data.get('error'): raise SystemExit(1)\n" +
            "if sys.argv[1]=='list-units':\n" +
            " for unit in data:\n" +
            "  if unit.startswith('hotstone-login@'): print(unit+' loaded active running')\n" +
            "else:\n" +
            " print(data.get(sys.argv[-1], 'LoadState=loaded\\nActiveState=inactive\\nMainPID=0\\nControlPID=0'))\n")
        self.systemctl.chmod(0o755)

    def hook(self, name, action, *, live=True, application=False):
        directory = 'DEBIAN' if application else 'native-DEBIAN'
        text = (SOURCE / 'packaging' / directory / name).read_text()
        if live and name in ('preinst', 'prerm') and not application:
            text = text.replace("CODE_LOCK = Path('/run/hotstone-login-code.lock')", f'CODE_LOCK = Path({str(self.lock)!r})')
            text = text.replace("SYSTEMD = Path('/run/systemd/system')", f'SYSTEMD = Path({str(self.systemd)!r})')
            text = text.replace("SYSTEMCTL = '/usr/bin/systemctl'", f'SYSTEMCTL = {str(self.systemctl)!r}')
            text = text.replace('if root.samefile(Path("/")):', 'if True:')
        script = self.root / (directory + '-' + name)
        script.write_text(text)
        return subprocess.run(['/bin/sh', str(script), action],
            env={'DPKG_ROOT': str(self.root), 'PATH': '/usr/bin:/bin'},
            capture_output=True, text=True, timeout=10)

    def acquire(self):
        return runtime.RuntimeLease.acquire(path=self.lock, marker=self.marker,
            native_marker=self.native, owner=os.getuid())

    def test_native_preinst_and_prerm_create_only_native_transition_marker(self):
        for script, action in (('preinst', 'install'), ('preinst', 'upgrade'), ('prerm', 'upgrade')):
            with self.subTest(script=script, action=action):
                self.native.unlink(missing_ok=True)
                result = self.hook(script, action)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.native.read_bytes(), NATIVE_BYTES)
                self.assertEqual(self.native.stat().st_mode & 0o777, 0o600)
                self.assertFalse(self.marker.exists())
                with self.assertRaisesRegex(RuntimeError, 'incomplete'):
                    self.acquire()

    def test_native_replacement_and_removal_refuse_a_running_legacy_listener(self):
        self.units.write_text(json.dumps({'hotstone-login.service':
            'LoadState=loaded\nActiveState=active\nMainPID=123\nControlPID=0'}))
        for script, action in (('preinst', 'upgrade'), ('prerm', 'upgrade'), ('prerm', 'remove')):
            with self.subTest(script=script, action=action):
                result = self.hook(script, action)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('running program code', result.stderr)
                self.assertFalse(self.native.exists())

    def test_native_replacement_refuses_a_live_runtime_kernel_lease(self):
        lease = self.acquire()
        try:
            for script in ('preinst', 'prerm'):
                result = self.hook(script, 'upgrade')
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('running program code', result.stderr)
                self.assertFalse(self.native.exists())
        finally:
            lease.close()

    def test_native_guard_refuses_unknown_service_state(self):
        self.units.write_text('{"error": true}')
        result = self.hook('preinst', 'upgrade')
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.native.exists())

    def test_native_guard_refuses_open_handover(self):
        (self.state / 'openssh-pending.json').write_text('{}')
        for script in ('preinst', 'prerm'):
            result = self.hook(script, 'upgrade')
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('rollback-openssh', result.stderr)
            self.assertFalse(self.native.exists())

    def test_offline_native_hook_never_queries_live_host_services(self):
        self.units.write_text('{"error": true}')
        result = self.hook('preinst', 'install', live=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.native.exists())
        self.assertFalse(self.lock.exists())

    def test_native_postinst_does_not_clear_application_transition(self):
        self.native.write_bytes(NATIVE_BYTES); self.native.chmod(0o600)
        self.marker.write_bytes(runtime.PACKAGE_MARKER_BYTES)
        result = self.hook('postinst', 'configure')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.native.exists())
        self.assertEqual(self.marker.read_bytes(), runtime.PACKAGE_MARKER_BYTES)
        with self.assertRaisesRegex(RuntimeError, 'incomplete'):
            self.acquire()

    def test_application_postinst_does_not_clear_native_transition(self):
        self.native.write_bytes(NATIVE_BYTES)
        self.marker.write_bytes(runtime.PACKAGE_MARKER_BYTES)
        result = self.hook('postinst', 'configure', live=False, application=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.marker.exists())
        self.assertEqual(self.native.read_bytes(), NATIVE_BYTES)
        with self.assertRaisesRegex(RuntimeError, 'incomplete'):
            self.acquire()

    def test_aborted_native_upgrade_retains_marker_until_successful_configuration(self):
        self.native.write_bytes(NATIVE_BYTES); self.native.chmod(0o600)
        for script, action in (('postinst', 'abort-upgrade'), ('postrm', 'abort-install'),
                               ('postrm', 'failed-upgrade'), ('prerm', 'failed-upgrade')):
            result = self.hook(script, action)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(self.native.read_bytes(), NATIVE_BYTES)
        result = self.hook('postinst', 'configure')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.native.exists())

    def test_aborted_application_upgrade_retains_its_marker(self):
        self.marker.write_bytes(runtime.PACKAGE_MARKER_BYTES)
        result = self.hook('postinst', 'abort-upgrade', live=False, application=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.marker.read_bytes(), runtime.PACKAGE_MARKER_BYTES)

    def test_native_postinst_refuses_an_unknown_or_symlinked_marker(self):
        self.native.write_bytes(b'unknown'); self.native.chmod(0o600)
        result = self.hook('postinst', 'configure')
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.native.read_bytes(), b'unknown')
        self.native.unlink(); target = self.root / 'target'
        target.write_bytes(NATIVE_BYTES); target.chmod(0o600); self.native.symlink_to(target)
        result = self.hook('postinst', 'configure')
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(self.native.is_symlink())
        self.assertEqual(target.read_bytes(), NATIVE_BYTES)

    def test_native_marker_fifo_does_not_hang_postinst_or_postrm(self):
        os.mkfifo(self.native, mode=0o600)
        for script, action in (('postinst', 'configure'), ('postrm', 'purge')):
            result = self.hook(script, action)
            self.assertNotEqual(result.returncode, 0)
            self.assertTrue(self.native.exists())

    def test_native_postrm_without_python_retains_state_and_succeeds(self):
        self.native.write_bytes(NATIVE_BYTES); self.native.chmod(0o600)
        text = (SOURCE / 'packaging/native-DEBIAN/postrm').read_text()
        script = self.root / 'postrm-no-python'
        script.write_text(text.replace('[ ! -x /usr/bin/python3 ]', f'[ ! -x "{self.root / "missing-python"}" ]'))
        result = subprocess.run(['/bin/sh', str(script), 'purge'],
            env={'DPKG_ROOT': str(self.root), 'PATH': '/usr/bin:/bin'},
            capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('state retained', result.stderr)
        self.assertEqual(self.native.read_bytes(), NATIVE_BYTES)

    def test_successful_native_removal_clears_only_its_marker(self):
        self.native.write_bytes(NATIVE_BYTES); self.native.chmod(0o600)
        self.marker.write_bytes(runtime.PACKAGE_MARKER_BYTES)
        result = self.hook('postrm', 'remove')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.native.exists())
        self.assertTrue(self.marker.exists())

    def test_shared_native_guard_functions_match_runtime_guard(self):
        installed = ast.parse((SOURCE / 'src/hotstone-login/runtime_identity.py').read_text())
        expected = {node.name: ast.dump(node, include_attributes=False) for node in installed.body
                    if isinstance(node, ast.FunctionDef)}
        for name in ('preinst', 'prerm'):
            text = (SOURCE / 'packaging/native-DEBIAN' / name).read_text()
            embedded = text.split('# BEGIN SHARED RUNTIME GUARD', 1)[1].split('\n', 1)[1].split('# END SHARED RUNTIME GUARD', 1)[0]
            for node in ast.parse(embedded).body:
                if isinstance(node, ast.FunctionDef):
                    self.assertEqual(ast.dump(node, include_attributes=False), expected[node.name])


class LegacyNativeRollbackTests(unittest.TestCase):
    VERSION = '0.12.0~beta.3+hotstone.1-1'

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.state = self.root / 'state'; self.state.mkdir(mode=0o700)
        self.stage = self.root / 'hotstone-setup-fixture'; self.stage.mkdir(mode=0o711)
        self.marker = self.state / 'native-package-changing'
        self.marker.write_bytes(NATIVE_BYTES); self.marker.chmod(0o600)
        self.record = self.state / 'installation-pending.json'
        self.journal = {'schema': 3, 'stage': str(self.stage), 'packages': [[installer.NATIVE, self.VERSION]]}
        self.record.write_text(json.dumps(self.journal)); self.record.chmod(0o600)
        self.archive = self.stage / (installer.NATIVE + '.previous.deb')
        shutil.copyfile(SOURCE / 'vendor' / f'libsshhs-server1_{self.VERSION}_amd64.deb', self.archive)
        extracted = self.root / 'extracted'
        subprocess.run(['dpkg-deb', '-x', str(self.archive), str(extracted)], check=True,
            capture_output=True, text=True, timeout=10)
        self.library = extracted / 'usr/lib/x86_64-linux-gnu/libsshhs_server.so.1'
        for name, value in (('NATIVE_RECOVERY_OWNER', os.getuid()), ('RECORD', self.record), ('DSO', self.library)):
            context = patch.object(installer, name, value)
            context.start(); self.addCleanup(context.stop)
        self.status = patch.object(installer, 'package_status', return_value=('installed', self.VERSION))
        self.status.start(); self.addCleanup(self.status.stop)

    def complete(self, previous=None):
        return installer.complete_native_rollback(previous if previous is not None else {installer.NATIVE: self.VERSION}, self.stage)

    def test_exact_recorded_archive_version_status_and_restored_dso_allow_cleanup(self):
        self.assertTrue(self.complete())
        self.assertFalse(self.marker.exists())
        # Wider installation/service recovery still owns these records.
        self.assertTrue(self.record.exists())
        self.assertTrue(self.stage.exists())
        self.assertFalse(self.complete())

    def test_direct_or_unrelated_downgrade_cannot_clear_the_marker(self):
        self.assertFalse(self.complete({installer.APP: 'old'}))
        self.assertTrue(self.marker.exists())
        self.record.unlink()
        with self.assertRaises(FileNotFoundError): self.complete()
        self.assertTrue(self.marker.exists())

    def test_unconfigured_or_wrong_installed_native_version_retains_marker(self):
        for status in [('unpacked', self.VERSION), ('installed', 'unexpected'), ('not-installed', '')]:
            with self.subTest(status=status), patch.object(installer, 'package_status', return_value=status):
                with self.assertRaisesRegex(RuntimeError, 'fully configured'): self.complete()
                self.assertTrue(self.marker.exists())

    def test_unpinned_archive_or_changed_restored_library_retains_marker(self):
        original = self.archive.read_bytes()
        self.archive.write_bytes(original + b'changed')
        with self.assertRaisesRegex(ValueError, 'pinned recorded package'): self.complete()
        self.assertTrue(self.marker.exists())
        self.archive.write_bytes(original)
        self.library.write_bytes(b'changed DSO')
        with self.assertRaisesRegex(ValueError, 'Restored native runtime'): self.complete()
        self.assertTrue(self.marker.exists())

    def test_unknown_newer_runtime_needs_its_own_successful_configuration(self):
        with self.assertRaisesRegex(RuntimeError, 'remains incomplete'):
            self.complete({installer.NATIVE: '0.12.0~beta.3+hotstone.2-1'})
        self.assertTrue(self.marker.exists())

    def test_journal_must_record_this_stage_and_one_exact_native_version(self):
        for changes in ({'stage': str(self.root / 'unrelated')}, {'packages': []},
                        {'packages': [[installer.NATIVE, self.VERSION], [installer.NATIVE, self.VERSION]]}):
            with self.subTest(changes=changes):
                self.record.write_text(json.dumps({**self.journal, **changes}))
                with self.assertRaisesRegex(ValueError, 'not recorded'): self.complete()
                self.assertTrue(self.marker.exists())

    def test_unknown_public_symlinked_and_fifo_markers_are_retained(self):
        self.marker.write_bytes(b'unknown')
        with self.assertRaises(PermissionError): self.complete()
        self.marker.write_bytes(NATIVE_BYTES); self.marker.chmod(0o644)
        with self.assertRaises(PermissionError): self.complete()
        self.marker.unlink(); self.marker.symlink_to(self.record)
        with self.assertRaises(OSError): self.complete()
        self.assertTrue(self.marker.is_symlink())
        self.marker.unlink(); os.mkfifo(self.marker, mode=0o600)
        with self.assertRaises(PermissionError): self.complete()
        self.assertTrue(self.marker.exists())

    def test_untrusted_journal_or_stage_cannot_authorize_cleanup(self):
        self.record.chmod(0o644)
        with self.assertRaises(PermissionError): self.complete()
        self.record.chmod(0o600); self.stage.chmod(0o777)
        with self.assertRaises(PermissionError): self.complete()
        self.assertTrue(self.marker.exists())


if __name__ == '__main__':
    unittest.main()
