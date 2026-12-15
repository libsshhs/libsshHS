"""Package/handover race tests: actual unprivileged dpkg, private roots and locks."""
from contextlib import contextmanager
import fcntl
import json
import os
import pwd
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SOURCE / 'src/hotstone-login'))
import setup_package_guard as guard


class PackageGuardTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.state = self.root / 'state'; self.state.mkdir(mode=0o700)
        self.run = self.root / 'run'; self.run.mkdir(mode=0o700)
        self.admin = self.root / 'dpkg'; self.admin.mkdir()
        self.config = self.root / 'dpkg.conf'; self.config.write_bytes(guard.DPKG_CONFIG_BYTES)
        self.wrapper = self.root / 'wrapper'; self.wrapper.write_text('#!/bin/sh\n'); self.wrapper.chmod(0o700)
        for name, value in {'OWNER': os.getuid(), 'STATE': self.state, 'RUN': self.run,
            'GATE': self.run / 'gate.lock', 'LEASES': self.run / 'leases', 'DPKG_ADMIN': self.admin, 'SYSTEMD': self.run,
            'DPKG_CONFIG': self.config, 'WRAPPER': self.wrapper}.items():
            context = patch.object(guard, name, value); context.start(); self.addCleanup(context.stop)
        context = patch.dict(os.environ, {'DPKG_ROOT': '', 'DPKG_HOOK_ACTION': 'install',
                                         'PATH': '/usr/sbin:/usr/bin:/sbin:/bin'}, clear=True)
        context.start(); self.addCleanup(context.stop)

    def test_packaged_hook_configuration_matches_verified_bytes(self):
        self.assertEqual((SOURCE / 'packaging/dpkg/20-hotstone-handover').read_bytes(), guard.DPKG_CONFIG_BYTES)
        self.assertIn('/etc/dpkg/dpkg.cfg.d/20-hotstone-handover', (SOURCE / 'packaging/DEBIAN/conffiles').read_text().splitlines())
        guard.verify_installed_guard()

    def test_removed_helper_leaves_retained_conffile_harmless(self):
        line = next(line for line in guard.DPKG_CONFIG_BYTES.decode().splitlines() if line.startswith('pre-invoke='))
        command = line.split('=', 1)[1].replace('/usr/lib/hotstone-login/hotstone-package-guard', str(self.root / 'removed-helper'))
        result = subprocess.run(['/bin/sh', '-c', command], capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_conffile_propagates_present_helpers_refusal(self):
        helper = self.root / 'helper'; helper.write_text('#!/bin/sh\nexit 1\n'); helper.chmod(0o700)
        line = next(line for line in guard.DPKG_CONFIG_BYTES.decode().splitlines() if line.startswith('pre-invoke='))
        command = line.split('=', 1)[1].replace('/usr/lib/hotstone-login/hotstone-package-guard', str(helper))
        result = subprocess.run(['/bin/sh', '-c', command], capture_output=True, text=True, timeout=5)
        self.assertNotEqual(result.returncode, 0)

    def test_pending_marker_blocks_package_transaction_before_creating_a_lease(self):
        (self.state / 'openssh-pending.json').write_text('malformed is still pending')
        with self.assertRaisesRegex(RuntimeError, 'rollback-openssh'):
            guard.before_transaction()
        self.assertFalse(guard.LEASES.exists())

    def test_pending_dangling_symlink_blocks(self):
        (self.state / 'openssh-pending.json').symlink_to(self.root / 'missing')
        with self.assertRaises(RuntimeError): guard.before_transaction()

    def test_offline_image_hook_does_not_touch_live_host(self):
        (self.state / 'openssh-pending.json').write_text('{}')
        with patch.dict(os.environ, {'DPKG_ROOT': str(self.root / 'image')}):
            guard.before_transaction()
        self.assertFalse(guard.GATE.exists())

    def test_unbooted_image_without_pending_handover_needs_no_live_root_pid(self):
        with patch.object(guard, 'SYSTEMD', self.root / 'not-booted'):
            guard.before_transaction()
        self.assertFalse(guard.GATE.exists())

    def test_slash_and_root_symlink_do_not_bypass_pending_guard(self):
        link = self.root / 'root-link'; link.symlink_to('/')
        (self.state / 'openssh-pending.json').write_text('{}')
        for spelling in ('/', str(link)):
            with patch.dict(os.environ, {'DPKG_ROOT': spelling}), self.assertRaises(RuntimeError):
                guard.before_transaction()

    def test_unknown_dpkg_action_fails_closed(self):
        with patch.dict(os.environ, {'DPKG_HOOK_ACTION': 'invented'}), self.assertRaises(PermissionError):
            guard.before_transaction()

    def test_handover_refuses_changed_or_symlinked_guard_config(self):
        self.config.write_text('pre-invoke=true\n')
        with self.assertRaisesRegex(RuntimeError, 'absent or changed'):
            with guard.handover_barrier(): self.fail('barrier must not open')
        self.config.unlink(); self.config.symlink_to(self.wrapper)
        with self.assertRaises(OSError): guard.verify_installed_guard()

    def test_hook_refuses_forged_environment_without_dpkg_ancestor(self):
        # A runuser/sudo ancestor can be rejected for ownership before the walk
        # reaches its final "no dpkg ancestor" error. Both are valid refusals.
        with self.assertRaises(PermissionError):
            guard.before_transaction()

    def _verified_dpkg(self):
        return patch.object(guard, '_dpkg_ancestor', return_value=dict(pid=42, start=123,
            parent=1, state='S', executable=str(guard.DPKG), exe_device=1, exe_inode=2))

    def test_abandoned_temporary_lease_names_are_not_published_records(self):
        guard.LEASES.mkdir(mode=0o700)
        (guard.LEASES / '.lease-abc123').write_bytes(b'')
        (guard.LEASES / '.lease-partial').write_text('{"schema":')
        (guard.LEASES / '.lease-symlink').symlink_to(self.root / 'missing')
        (guard.LEASES / '.lease-directory').mkdir()
        self.assertEqual(guard._leases(), [])

    def test_corrupt_published_lease_warns_but_allows_verified_dpkg_without_handover(self):
        guard.LEASES.mkdir(mode=0o700)
        (guard.LEASES / '42-123.json').write_bytes(b'')
        with self._verified_dpkg(), patch.object(guard, '_warn_allowed') as warning:
            guard.before_transaction()
        warning.assert_called_once()
        self.assertIsInstance(warning.call_args.args[0], json.JSONDecodeError)
        # It is still unsafe to START a new handover with unverified records.
        with self.assertRaises(json.JSONDecodeError):
            with guard.handover_barrier(): self.fail('corrupt guard must deny handover')

    def test_untrusted_lease_directory_warns_without_disabling_security_updates(self):
        guard.LEASES.mkdir(mode=0o777); guard.LEASES.chmod(0o777)
        with self._verified_dpkg(), patch.object(guard, '_warn_allowed') as warning:
            guard.before_transaction()
        self.assertIsInstance(warning.call_args.args[0], PermissionError)

    def test_guard_directory_creation_error_can_fail_open_only_when_idle(self):
        with self._verified_dpkg(), patch.object(guard, '_directory', side_effect=PermissionError('runtime directory mode')):
            with patch.object(guard, '_warn_allowed') as warning:
                guard.before_transaction()
        warning.assert_called_once()

    def test_lease_write_failure_is_allowed_and_reported_to_stderr_and_syslog(self):
        with self._verified_dpkg(), patch.object(guard, '_save_lease', side_effect=OSError(28, 'No space left on device')):
            with patch.object(guard.sys, 'stderr') as stderr, patch.object(guard.syslog, 'syslog') as journal:
                guard.before_transaction()
        journal.assert_called_once()
        self.assertEqual(journal.call_args.args[0], guard.syslog.LOG_WARNING)
        self.assertIn('allowing this verified dpkg transaction', journal.call_args.args[1])
        self.assertIn('No space left on device', journal.call_args.args[1])
        self.assertTrue(stderr.write.called)

    def test_warning_output_failure_does_not_block_an_idle_transaction(self):
        with self._verified_dpkg(), patch.object(guard, '_save_lease', side_effect=OSError('lease error')):
            with patch.object(guard.sys, 'stderr') as stderr, patch.object(guard.syslog, 'syslog', side_effect=OSError('journal full')):
                stderr.write.side_effect = OSError('terminal gone')
                guard.before_transaction()

    def test_pending_marker_is_not_bypassed_by_a_lease_error(self):
        (self.state / 'openssh-pending.json').write_text('pending')
        with self._verified_dpkg(), patch.object(guard, '_leases', side_effect=ValueError('bad record')):
            with patch.object(guard, '_warn_allowed') as warning, self.assertRaises(guard.PendingHandover):
                guard.before_transaction()
        warning.assert_not_called()

    def test_unknown_pending_state_does_not_fail_open(self):
        with self._verified_dpkg(), patch.object(guard, '_pending', side_effect=PermissionError('unreadable state')):
            with patch.object(guard, '_warn_allowed') as warning, self.assertRaises(PermissionError):
                guard.before_transaction()
        warning.assert_not_called()

    def test_pending_marker_appearing_during_a_failure_prevents_fail_open(self):
        def fail():
            (self.state / 'openssh-pending.json').write_text('pending')
            raise ValueError('bad record')
        with self._verified_dpkg(), patch.object(guard, '_leases', side_effect=fail):
            with patch.object(guard, '_warn_allowed') as warning, self.assertRaises(ValueError):
                guard.before_transaction()
        warning.assert_not_called()

    def test_fallback_does_not_ignore_a_held_coordination_gate(self):
        with guard.GATE.open('a+') as held:
            fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self._verified_dpkg(), patch.object(guard, '_directory', side_effect=PermissionError('runtime directory mode')):
                with patch.object(guard, '_warn_allowed') as warning, self.assertRaises(PermissionError):
                    guard.before_transaction()
            warning.assert_not_called()

    def test_bad_lease_blocks_instead_of_being_ignored(self):
        guard.LEASES.mkdir(mode=0o700)
        (guard.LEASES / 'bad.json').write_text('{"schema":99}')
        with self.assertRaisesRegex(ValueError, 'Malformed'):
            guard._leases()

    def test_dangling_or_untrusted_lease_blocks(self):
        guard.LEASES.mkdir(mode=0o700)
        (guard.LEASES / 'foreign').symlink_to(self.root / 'missing')
        with self.assertRaises(OSError): guard._leases()

    def test_handover_refuses_existing_dpkg_process_even_without_lease(self):
        with patch.object(guard, '_existing_dpkg_processes', return_value=[{'pid': 123}]), self.assertRaisesRegex(RuntimeError, 'already running'):
            with guard.handover_barrier(): self.fail('barrier must not open')

    def test_real_posix_frontend_and_database_locks_are_honored(self):
        for name in ('lock-frontend', 'lock'):
            with self.subTest(name=name):
                script = 'import os,fcntl,sys; f=open(sys.argv[1],"a+"); fcntl.lockf(f,fcntl.LOCK_EX); print("ready",flush=True); sys.stdin.read(1)'
                process = subprocess.Popen([sys.executable, '-I', '-B', '-c', script, str(self.admin / name)],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
                try:
                    self.assertEqual(process.stdout.readline().strip(), 'ready')
                    with patch.object(guard, '_existing_dpkg_processes', return_value=[]), self.assertRaisesRegex(RuntimeError, 'already running'):
                        with guard.handover_barrier(): self.fail('database lock must block')
                finally:
                    process.communicate('x', timeout=5)

    def test_coordination_blocks_hook_while_handover_is_preparing(self):
        script = ('import fcntl,sys; f=open(sys.argv[1],"a+"); fcntl.flock(f,fcntl.LOCK_EX); '
                  'print("ready",flush=True); sys.stdin.read(1)')
        process = subprocess.Popen([sys.executable, '-I', '-B', '-c', script, str(guard.GATE)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        try:
            self.assertEqual(process.stdout.readline().strip(), 'ready')
            with self._verified_dpkg(), self.assertRaisesRegex(RuntimeError, 'coordination is active'):
                guard.before_transaction()
        finally:
            process.communicate('x', timeout=5)

    def _dpkg_fixture(self):
        if not shutil.which('dpkg') or not shutil.which('dpkg-deb'):
            self.skipTest('dpkg tools are unavailable')
        package = self.root / 'package'; (package / 'DEBIAN').mkdir(parents=True)
        (package / 'DEBIAN/control').write_text('Package: hotstone-guard-fixture\nVersion: 1.0\nArchitecture: all\n'
            'Maintainer: Test <test@example.invalid>\nDescription: Scriptless private package transaction fixture\n')
        archive = self.root / 'fixture.deb'
        result = subprocess.run(['dpkg-deb', '--build', str(package), str(archive)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        image = self.root / 'image'; admin = image / 'var/lib/dpkg'; admin.mkdir(parents=True)
        (admin / 'status').write_text('')
        hook = self.root / 'test-hook.py'
        # This shim only retargets the guard to the private fixture/ordinary UID.
        # The delivered guard and both packaged configurations are unchanged.
        hook.write_text('import sys,os\nfrom pathlib import Path\n'
            f'sys.path.insert(0,{str(SOURCE / "src/hotstone-login")!r})\nimport setup_package_guard as g\n'
            f'g.OWNER={os.getuid()}\ng.STATE=Path({str(self.state)!r})\ng.RUN=Path({str(self.run)!r})\n'
            f'g.GATE=Path({str(guard.GATE)!r})\ng.LEASES=Path({str(guard.LEASES)!r})\ng.SYSTEMD=Path({str(self.run)!r})\n'
            'g.live_root=lambda: True\ng.before_transaction()\n')
        command = ['dpkg', '--force-not-root', '--root=' + str(image), '--admindir=' + str(admin),
                   '--log=' + str(self.root / 'dpkg.log'), '--no-triggers',
                   '--pre-invoke=' + sys.executable + ' -I -B ' + str(hook)]
        return command, archive, admin

    def test_actual_dpkg_rejects_pending_handover_before_unpack(self):
        command, archive, admin = self._dpkg_fixture()
        (self.state / 'openssh-pending.json').write_text('{}')
        result = subprocess.run([*command, '--install', str(archive)], capture_output=True, text=True, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn('hotstone-guard-fixture', (admin / 'status').read_text())
        self.assertIn('rollback-openssh', result.stderr)

    def test_actual_dpkg_accepts_abandoned_temporary_file_without_pending_handover(self):
        command, archive, admin = self._dpkg_fixture()
        guard.LEASES.mkdir(mode=0o700)
        (guard.LEASES / '.lease-abc123').write_bytes(b'')
        result = subprocess.run([*command, '--install', str(archive)], capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('Status: install ok installed', (admin / 'status').read_text())

    def test_actual_dpkg_warns_and_installs_despite_corrupt_published_lease(self):
        command, archive, admin = self._dpkg_fixture()
        guard.LEASES.mkdir(mode=0o700)
        (guard.LEASES / 'bad.json').write_bytes(b'')
        result = subprocess.run([*command, '--install', str(archive)], capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('Status: install ok installed', (admin / 'status').read_text())
        self.assertIn('allowing this verified dpkg transaction', result.stderr)

    def test_actual_apt_uses_the_same_guard_and_can_retry_after_handover(self):
        if not shutil.which('apt-get'):
            self.skipTest('apt-get is unavailable')
        command, archive, admin = self._dpkg_fixture()
        aptdir = self.root / 'apt'; aptdir.mkdir()
        for name in ('parts', 'sourceparts', 'lists', 'archives', 'log', 'lists/partial', 'archives/partial'):
            (aptdir / name).mkdir()
        # APT_CONFIG is processed first. Empty private parts/source directories
        # exclude host hooks/repositories; dpkg writes only the private image.
        values = {'Dir::Etc::parts': str(aptdir / 'parts'), 'Dir::Etc::main': '/dev/null',
            'Dir::Etc::sourcelist': '/dev/null', 'Dir::Etc::sourceparts': str(aptdir / 'sourceparts'),
            'Dir::State::status': str(admin / 'status'), 'Dir::State::lists': str(aptdir / 'lists'),
            'Dir::State::extended_states': str(aptdir / 'extended_states'),
            'Dir::Cache::archives': str(aptdir / 'archives'), 'Dir::Cache::pkgcache': '',
            'Dir::Cache::srcpkgcache': '', 'Dir::Log': str(aptdir / 'log'), 'Debug::NoLocking': 'true',
            'APT::Sandbox::User': pwd.getpwuid(os.getuid()).pw_name}
        config = aptdir / 'apt.conf'
        config.write_text('\n'.join(key + ' "' + value + '";' for key, value in values.items()) + '\n')
        arguments = ['apt-get', '--assume-yes']
        for option in command[1:]: arguments += ['-o', 'DPkg::Options::=' + option]
        arguments += ['install', str(archive)]
        environment = {**os.environ, 'APT_CONFIG': str(config), 'LC_ALL': 'C'}
        pending = self.state / 'openssh-pending.json'; pending.write_text('{}')
        result = subprocess.run(arguments, capture_output=True, text=True, timeout=20, env=environment)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('rollback-openssh', result.stdout + result.stderr)
        self.assertNotIn('hotstone-guard-fixture', (admin / 'status').read_text())
        pending.unlink()
        guard.LEASES.mkdir(mode=0o700)
        (guard.LEASES / 'bad.json').write_bytes(b'')
        result = subprocess.run(arguments, capture_output=True, text=True, timeout=20, env=environment)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('Status: install ok installed', (admin / 'status').read_text())
        self.assertIn('allowing this verified dpkg transaction', result.stdout + result.stderr)

    def test_actual_dpkg_pre_hook_lease_closes_the_prelock_race(self):
        command, archive, admin = self._dpkg_fixture()
        ready, release = self.root / 'ready', self.root / 'release'
        pause = self.root / 'pause.py'
        pause.write_text('from pathlib import Path\nimport time\n'
            f'Path({str(ready)!r}).write_text("ready")\n'
            f'while not Path({str(release)!r}).exists(): time.sleep(.01)\n')
        process = subprocess.Popen([*command, '--pre-invoke=' + sys.executable + ' -I -B ' + str(pause),
                                    '--install', str(archive)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            deadline = time.monotonic() + 5
            while not ready.exists() and process.poll() is None and time.monotonic() < deadline:
                time.sleep(.01)
            self.assertTrue(ready.exists(), 'real dpkg did not reach its second pre-hook')
            self.assertEqual(len(guard._leases()), 1)
            # At this exact pre-hook point, both real dpkg database locks are
            # still available. The process lease must nonetheless deny handover.
            for name in ('lock-frontend', 'lock'):
                with (admin / name).open('a+') as stream:
                    fcntl.lockf(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with patch.object(guard, '_existing_dpkg_processes', return_value=[]), self.assertRaisesRegex(RuntimeError, 'already running'):
                with guard.handover_barrier(): self.fail('pre-hook lease must block')
            self.assertFalse((self.state / 'openssh-pending.json').exists())
        finally:
            release.write_text('continue')
            stdout, stderr = process.communicate(timeout=10)
        self.assertEqual(process.returncode, 0, stderr)
        self.assertIn('Status: install ok installed', (admin / 'status').read_text())
        self.assertEqual(guard._leases(), [])

    def test_actual_dpkg_without_lease_still_blocks_handover_in_prelock_gap(self):
        command, archive, admin = self._dpkg_fixture()
        hook = self.root / 'test-hook.py'
        hook.write_text(hook.read_text().replace('g.before_transaction()',
            'def failed_save(process):\n    raise OSError(28,"fixture lease disk full")\n'
            'g._save_lease=failed_save\ng.before_transaction()'))
        ready, release = self.root / 'ready', self.root / 'release'
        pause = self.root / 'pause.py'
        pause.write_text('from pathlib import Path\nimport time\n'
            f'Path({str(ready)!r}).write_text("ready")\n'
            f'while not Path({str(release)!r}).exists(): time.sleep(.01)\n')
        process = subprocess.Popen([*command, '--pre-invoke=' + sys.executable + ' -I -B ' + str(pause),
                                    '--install', str(archive)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            deadline = time.monotonic() + 10
            while not ready.exists() and process.poll() is None and time.monotonic() < deadline:
                time.sleep(.01)
            self.assertTrue(ready.exists(), 'real dpkg did not reach its second pre-hook')
            self.assertEqual(guard._leases(), [])
            # The /proc scan closes the same pre-lock gap even when optional
            # lease recording failed. No process enumeration is mocked here.
            for name in ('lock-frontend', 'lock'):
                with (admin / name).open('a+') as stream:
                    fcntl.lockf(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaisesRegex(RuntimeError, 'already running'):
                with guard.handover_barrier(): self.fail('live dpkg must block handover')
            self.assertFalse((self.state / 'openssh-pending.json').exists())
        finally:
            release.write_text('continue')
            stdout, stderr = process.communicate(timeout=10)
        self.assertEqual(process.returncode, 0, stderr)
        self.assertIn('fixture lease disk full', stderr)
        self.assertIn('Status: install ok installed', (admin / 'status').read_text())

    def test_successful_barrier_keeps_guard_until_pending_is_durable(self):
        with patch.object(guard, '_existing_dpkg_processes', return_value=[]):
            with guard.handover_barrier():
                (self.state / 'openssh-pending.json').write_text('{}')
        with self.assertRaisesRegex(RuntimeError, 'Pending OpenSSH handover'):
            guard.before_transaction()


if __name__ == '__main__':
    unittest.main()
