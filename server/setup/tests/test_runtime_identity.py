"""Real file identities, kernel leases and the actual isolated preinst guard."""
import ast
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
sys.path.insert(0, str(SOURCE / 'src/hotstone-login'))
import runtime_identity as runtime


class RuntimeIdentityTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.code = self.root / 'code'
        self.code.mkdir()
        (self.code / 'login_server.py').write_text('GENERATION = 1\n')
        (self.code / 'worker.py').write_text('GENERATION = 1\n')
        self.library = self.root / 'native.so'
        self.library.write_bytes(b'isolated native generation 1')
        self.identity = runtime.CodeIdentity(self.code, self.library)

    def test_identical_replacement_retains_identity(self):
        first = self.identity.sha256
        file = self.code / 'worker.py'
        file.unlink()
        file.write_text('GENERATION = 1\n')
        self.identity.verify()
        self.assertEqual(runtime.CodeIdentity(self.code, self.library).sha256, first)

    def test_changed_module_cannot_start_mixed_generation(self):
        (self.code / 'worker.py').write_text('GENERATION = 2\n')
        with self.assertRaisesRegex(RuntimeError, 'mixed-version'):
            self.identity.verify()

    def test_added_module_is_a_different_generation(self):
        (self.code / 'late_import.py').write_text('GENERATION = 2\n')
        with self.assertRaisesRegex(RuntimeError, 'mixed-version'):
            self.identity.verify()

    def test_removed_module_cannot_start_child(self):
        (self.code / 'worker.py').unlink()
        with self.assertRaisesRegex(RuntimeError, 'mixed-version'):
            self.identity.verify()

    def test_changed_native_bytes_are_detected(self):
        self.library.write_bytes(b'isolated native generation 2')
        with self.assertRaisesRegex(RuntimeError, 'mixed-version'):
            self.identity.verify()

    def test_native_soname_target_change_is_detected(self):
        soname = self.root / 'soname.so.1'
        soname.symlink_to(self.library)
        identity = runtime.CodeIdentity(self.code, soname)
        second = self.root / 'native2.so'
        second.write_bytes(self.library.read_bytes())
        soname.unlink()
        soname.symlink_to(second)
        with self.assertRaisesRegex(RuntimeError, 'mixed-version'):
            identity.verify()

    def test_symlinked_python_and_nonregular_native_are_rejected(self):
        target = self.code / 'worker.py'
        target.unlink()
        target.symlink_to(self.library)
        with self.assertRaisesRegex(RuntimeError, 'mixed-version'):
            self.identity.verify()
        target.unlink()
        target.write_text('GENERATION = 1\n')
        self.library.unlink()
        os.mkfifo(self.library)
        with self.assertRaisesRegex(RuntimeError, 'mixed-version'):
            self.identity.verify()

    def test_package_marker_blocks_start_until_removed(self):
        marker = self.root / 'package-changing'
        marker.write_text('incomplete')
        lock = self.root / 'code.lock'
        with self.assertRaisesRegex(RuntimeError, 'incomplete'):
            runtime.RuntimeLease.acquire(path=lock, marker=marker, owner=os.getuid())
        marker.unlink()
        lease = runtime.RuntimeLease.acquire(path=lock, marker=marker, owner=os.getuid())
        lease.close()
        lease.close()

    def test_shared_runtime_lease_excludes_real_exclusive_package_lock(self):
        lock = self.root / 'code.lock'
        lease = runtime.RuntimeLease.acquire(path=lock, marker=self.root / 'absent', owner=os.getuid())
        try:
            with lock.open('r+') as stream:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        finally:
            lease.close()
        with lock.open('r+') as stream:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_exclusive_package_lock_excludes_start_even_without_marker(self):
        lock = self.root / 'code.lock'
        lock.touch(mode=0o600)
        with lock.open('r+') as stream:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaisesRegex(RuntimeError, 'transition is active'):
                runtime.RuntimeLease.acquire(path=lock, marker=self.root / 'absent', owner=os.getuid())

    def test_dangling_marker_and_untrusted_lock_are_not_bypasses(self):
        lock = self.root / 'code.lock'
        marker = self.root / 'package-changing'
        marker.symlink_to(self.root / 'absent')
        with self.assertRaisesRegex(RuntimeError, 'incomplete'):
            runtime.RuntimeLease.acquire(path=lock, marker=marker, owner=os.getuid())
        marker.unlink()
        lock.chmod(0o644)
        with self.assertRaises(PermissionError):
            runtime.RuntimeLease.acquire(path=lock, marker=marker, owner=os.getuid())


class PackageRuntimeGuardTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.run = self.root / 'run'
        self.run.mkdir()
        self.state = self.root / 'var/lib/hotstone-login'
        self.state.mkdir(parents=True)
        self.systemd = self.run / 'systemd/system'
        self.systemd.mkdir(parents=True)
        self.units = self.root / 'units.json'
        self.units.write_text('{}')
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
        text = (SOURCE / 'packaging/DEBIAN/preinst').read_text()
        # Isolated temporary script: no production path/environment bypass.
        text = text.replace("CODE_LOCK = Path('/run/hotstone-login-code.lock')", f'CODE_LOCK = Path({str(self.run / "hotstone-login-code.lock")!r})')
        text = text.replace("SYSTEMD = Path('/run/systemd/system')", f'SYSTEMD = Path({str(self.systemd)!r})')
        text = text.replace("SYSTEMCTL = '/usr/bin/systemctl'", f'SYSTEMCTL = {str(self.systemctl)!r}')
        text = text.replace('if root.samefile(Path("/")):', 'if True:')
        self.hook = self.root / 'preinst'
        self.hook.write_text(text)

    def preinst(self):
        return subprocess.run(['/bin/sh', str(self.hook), 'upgrade'],
                              env={'DPKG_ROOT': str(self.root), 'PATH': '/usr/bin:/bin'},
                              capture_output=True, text=True, timeout=10)

    def test_inactive_runtime_allows_package_marker_then_blocks_restart(self):
        result = self.preinst()
        self.assertEqual(result.returncode, 0, result.stderr)
        marker = self.state / 'package-changing'
        self.assertTrue(marker.exists())
        with self.assertRaisesRegex(RuntimeError, 'incomplete'):
            runtime.RuntimeLease.acquire(path=self.run / 'hotstone-login-code.lock', marker=marker, owner=os.getuid())

    def test_old_supervisor_without_lease_is_rejected_before_marker_or_files_change(self):
        self.units.write_text(json.dumps({'hotstone-login.service': 'LoadState=loaded\nActiveState=active\nMainPID=123\nControlPID=0'}))
        result = self.preinst()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('independent', result.stderr)
        self.assertFalse((self.state / 'package-changing').exists())

    def test_activating_deactivating_and_lingering_processes_are_rejected(self):
        for state, pid in [('activating', '0'), ('deactivating', '0'), ('inactive', '123'), ('failed', '123')]:
            with self.subTest(state=state, pid=pid):
                self.units.write_text(json.dumps({'hotstone-login.service': f'LoadState=loaded\nActiveState={state}\nMainPID={pid}\nControlPID=0'}))
                self.assertNotEqual(self.preinst().returncode, 0)
                self.assertFalse((self.state / 'package-changing').exists())

    def test_legacy_socket_and_session_instances_are_rejected(self):
        for name in ('hotstone-login.socket', 'hotstone-login@42.service'):
            with self.subTest(unit=name):
                self.units.write_text(json.dumps({name: 'LoadState=loaded\nActiveState=active\nMainPID=0\nControlPID=0'}))
                self.assertNotEqual(self.preinst().returncode, 0)

    def test_unknown_systemd_state_is_rejected(self):
        for data in ({'error': True}, {'hotstone-login.service': 'LoadState=loaded\n'}):
            self.units.write_text(json.dumps(data))
            self.assertNotEqual(self.preinst().returncode, 0)

    def test_new_supervisor_kernel_lease_blocks_actual_preinst(self):
        lease = runtime.RuntimeLease.acquire(path=self.run / 'hotstone-login-code.lock',
                                             marker=self.state / 'package-changing', owner=os.getuid())
        try:
            result = self.preinst()
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('running program code', result.stderr)
            self.assertFalse((self.state / 'package-changing').exists())
        finally:
            lease.close()
        self.assertEqual(self.preinst().returncode, 0)

    def test_embedded_preinst_implementation_matches_installed_guard(self):
        text = (SOURCE / 'packaging/DEBIAN/preinst').read_text()
        embedded = text.split('# BEGIN SHARED RUNTIME GUARD', 1)[1].split('\n', 1)[1].split('# END SHARED RUNTIME GUARD', 1)[0]
        installed = ast.parse((SOURCE / 'src/hotstone-login/runtime_identity.py').read_text())
        functions = {node.name: ast.dump(node, include_attributes=False) for node in installed.body if isinstance(node, ast.FunctionDef)}
        for node in ast.parse(embedded).body:
            if isinstance(node, ast.FunctionDef):
                self.assertEqual(ast.dump(node, include_attributes=False), functions[node.name])


if __name__ == '__main__':
    unittest.main()
