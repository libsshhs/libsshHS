"""Package rollback ordering, exact-version dependencies and durable failure state.

Most tests use a dependency-aware backend. The optional dpkg test installs only
tiny data-only fixtures into a disposable --root/--admindir as a non-root user;
its packages contain no maintainer scripts or triggers.
"""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src/hotstone-login'))
import installer
from setup_i18n import set_language

REAL_VERSION = installer.version_in_deb
REAL_STATUS = installer.package_status
NATIVE, APP = installer.NATIVE, installer.APP
OLD_NATIVE, OLD_APP = '0.12.0-beta.3-1', '0.1.0-preview.2-1'
NEW_NATIVE, NEW_APP = '0.12.0-beta.3.17773e9-1', '0.1.0-preview.3-1'


class Packages:
    def __init__(self):
        self.installed = {NATIVE: ('installed', NEW_NATIVE), APP: ('installed', NEW_APP)}
        self.dependencies = {OLD_APP: OLD_NATIVE, NEW_APP: NEW_NATIVE}
        self.calls = []
        self.fail = None

    def status(self, name):
        return self.installed.get(name, ('not-installed', ''))

    def metadata(self, path, name):
        value = json.loads(path.read_text())
        if value['name'] != name:
            raise ValueError('Unexpected recovery package name')
        return value['version']

    def run(self, args, *, check=False):
        self.calls.append(tuple(map(str, args)))
        if self.fail and self.fail(args):
            raise subprocess.CalledProcessError(1, args, stderr='simulated package failure')
        if args[:2] == ['dpkg', '--remove']:
            name = args[2]
            if name == NATIVE and self.status(APP)[0] not in ('not-installed', 'config-files'):
                raise subprocess.CalledProcessError(1, args, stderr='app still depends on native')
            self.installed[name] = ('config-files', self.status(name)[1])
        elif args[:2] == ['dpkg', '-i']:
            # Like dpkg -i, unpack the entire argv set before configuration.
            for path in args[2:]:
                value = json.loads(path.read_text())
                self.installed[value['name']] = ('unpacked', value['version'])
            if self.status(APP)[0] not in ('not-installed', 'config-files'):
                expected = self.dependencies[self.status(APP)[1]]
                if self.status(NATIVE)[1] != expected:
                    raise subprocess.CalledProcessError(1, args, stderr='exact native version is missing')
            for path in args[2:]:
                value = json.loads(path.read_text())
                self.installed[value['name']] = ('installed', value['version'])
        else:
            raise AssertionError('Unexpected package operation: ' + repr(args))
        return subprocess.CompletedProcess(args, 0, '', '')


class PackageRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.base = Path(self.stack.enter_context(tempfile.TemporaryDirectory(prefix='hotstone-package-rollback-')))
        self.state = self.base / 'state'
        self.state.mkdir()
        self.stage = self.base / 'stage'
        self.stage.mkdir()
        self.record = self.state / 'installation-pending.json'
        self.marker = self.state / 'package-changing'
        self.marker.write_text('The new postinst did not complete.\n')
        self.marker.chmod(0o600)
        self.config = self.base / 'server.toml'
        self.config.write_bytes(b'new configuration')
        self.account = SimpleNamespace(pw_name='tester', pw_uid=os.getuid(), pw_gid=os.getgid(),
                                       pw_dir=str(self.base / 'home'), pw_shell='/bin/bash', pw_gecos='Fixture')
        self.settings = SimpleNamespace(user=self.account.pw_name)
        self.packages = Packages()
        self.restored = False
        set_language('en')
        for key, value in (('RECORD', self.record), ('FILES', (self.config,)),
                           ('run', self.packages.run), ('package_status', self.packages.status),
                           ('version_in_deb', self.packages.metadata)):
            self.stack.enter_context(patch.object(installer, key, value))
        self.stack.enter_context(patch.object(installer.Settings, 'load', return_value=self.settings))
        self.stack.enter_context(patch.object(installer.pwd, 'getpwnam', return_value=self.account))
        self.stack.enter_context(patch.object(installer, 'keys', return_value=b''))
        self.stack.enter_context(patch.object(installer, 'unit_state', return_value={'enabled': 'disabled', 'active': False}))
        self.ctl = self.stack.enter_context(patch.object(installer, 'ctl', return_value=''))
        self.restore = self.stack.enter_context(patch.object(installer, 'restore_unit', side_effect=self.restore_listener))
        self.emit = self.stack.enter_context(patch.object(installer, 'emit'))
        self.journal([(NATIVE, OLD_NATIVE), (APP, OLD_APP)])

    def journal(self, entries):
        for name, old in entries:
            if old and name in (NATIVE, APP):
                (self.stage / (name + '.previous.deb')).write_text(json.dumps({'name': name, 'version': old}))
        installer.save(self.record, {'schema': 2, 'account': installer.account_identity(self.account),
            'stage': str(self.stage), 'socket': {'enabled': 'enabled', 'active': True}, 'rebind': True,
            'packages': entries, 'files': {str(self.config): ['b2xkIGNvbmZpZ3VyYXRpb24=', 0o600]}})

    def restore_listener(self, unit, state):
        # Older postinst scripts do not remove the new marker. It must remain
        # until configuration and listener recovery have completed as well.
        if self.marker.exists():
            self.assertTrue(self.record.exists())
        self.assertEqual(self.config.read_bytes(), b'old configuration')
        self.restored = True

    def assert_pending(self):
        self.assertTrue(self.record.exists())
        self.assertTrue(self.stage.exists())
        self.assertTrue(self.marker.exists())
        self.emit.assert_not_called()

    def test_exactly_coupled_previous_app_and_native_are_installed_together(self):
        self.journal([(APP, OLD_APP), (NATIVE, OLD_NATIVE)])
        installer._recover()
        self.assertEqual(self.packages.calls, [('dpkg', '-i', str(self.stage / (NATIVE + '.previous.deb')),
                                               str(self.stage / (APP + '.previous.deb')))])
        self.assertEqual(self.packages.status(APP), ('installed', OLD_APP))
        self.assertEqual(self.packages.status(NATIVE), ('installed', OLD_NATIVE))
        self.assertTrue(self.restored)
        self.assertFalse(self.record.exists())
        self.assertFalse(self.stage.exists())
        self.assertFalse(self.marker.exists())

    def test_first_install_removes_app_before_native(self):
        self.journal([(NATIVE, ''), (APP, '')])
        installer._recover()
        self.assertEqual(self.packages.calls, [('dpkg', '--remove', APP), ('dpkg', '--remove', NATIVE)])
        self.assertFalse(self.marker.exists())

    def test_new_app_is_removed_before_existing_native_is_downgraded(self):
        self.journal([(NATIVE, OLD_NATIVE), (APP, '')])
        installer._recover()
        self.assertEqual(self.packages.calls, [('dpkg', '--remove', APP),
                                               ('dpkg', '-i', str(self.stage / (NATIVE + '.previous.deb')))])
        self.assertEqual(self.packages.status(NATIVE), ('installed', OLD_NATIVE))

    def test_only_changed_app_is_reinstalled_when_native_already_matches(self):
        self.packages.installed[NATIVE] = ('installed', OLD_NATIVE)
        self.journal([(APP, OLD_APP)])
        installer._recover()
        self.assertEqual(self.packages.calls, [('dpkg', '-i', str(self.stage / (APP + '.previous.deb')))])

    def test_already_removed_additions_are_not_removed_again(self):
        self.journal([(NATIVE, ''), (APP, '')])
        self.packages.installed = {NATIVE: ('not-installed', ''), APP: ('config-files', NEW_APP)}
        installer._recover()
        self.assertEqual(self.packages.calls, [])
        self.assertFalse(self.marker.exists())

    def test_wrong_rollback_version_is_rejected_before_removing_new_app(self):
        self.journal([(NATIVE, OLD_NATIVE), (APP, '')])
        (self.stage / (NATIVE + '.previous.deb')).write_text(json.dumps({'name': NATIVE, 'version': NEW_NATIVE}))
        with self.assertRaisesRegex(ValueError, 'must contain version'):
            installer._recover()
        self.assertEqual(self.packages.calls, [])
        self.assert_pending()

    def test_missing_rollback_material_stops_before_package_mutations(self):
        (self.stage / (APP + '.previous.deb')).unlink()
        with self.assertRaises(FileNotFoundError):
            installer._recover()
        self.assertEqual(self.packages.calls, [])
        self.assert_pending()

    def test_failed_group_restore_preserves_marker_journal_and_staging(self):
        self.packages.fail = lambda args: args[1] == '-i'
        with self.assertRaises(subprocess.CalledProcessError):
            installer._recover()
        self.restore.assert_not_called()
        self.assertEqual(self.config.read_bytes(), b'new configuration')
        self.assert_pending()

    def test_failed_removal_does_not_attempt_dependency_downgrade(self):
        self.journal([(NATIVE, OLD_NATIVE), (APP, '')])
        self.packages.fail = lambda args: args[1] == '--remove'
        with self.assertRaises(subprocess.CalledProcessError):
            installer._recover()
        self.assertEqual(self.packages.calls, [('dpkg', '--remove', APP)])
        self.assert_pending()

    def test_interrupted_removal_is_idempotent_on_retry(self):
        self.journal([(NATIVE, ''), (APP, '')])
        self.packages.fail = lambda args: args[1:] == ['--remove', NATIVE]
        with self.assertRaises(subprocess.CalledProcessError):
            installer._recover()
        self.assert_pending()
        self.packages.fail = None
        installer._recover()
        self.assertEqual(self.packages.calls.count(('dpkg', '--remove', APP)), 1)
        self.assertEqual(self.packages.calls.count(('dpkg', '--remove', NATIVE)), 2)
        self.assertFalse(self.marker.exists())

    def test_listener_failure_after_package_restore_keeps_marker_and_journal(self):
        self.restore.side_effect = RuntimeError('listener recovery failed')
        with self.assertRaisesRegex(RuntimeError, 'listener recovery failed'):
            installer._recover()
        self.assertEqual(self.packages.status(APP), ('installed', OLD_APP))
        self.assert_pending()

    def test_configuration_failure_after_package_restore_keeps_marker_and_journal(self):
        with patch.object(installer, 'write', side_effect=OSError('configuration recovery failed')):
            with self.assertRaisesRegex(OSError, 'configuration recovery failed'):
                installer._recover()
        self.restore.assert_not_called()
        self.assert_pending()

    def test_verified_native_marker_cleanup_precedes_listener_restoration(self):
        native_marker = self.state / 'native-package-changing'
        native_marker.write_bytes(installer.NATIVE_MARKER_BYTES)
        sequence = []
        def finish(previous, stage):
            self.assertEqual(previous[NATIVE], OLD_NATIVE)
            self.assertEqual(stage, self.stage)
            self.assertEqual(self.packages.status(NATIVE), ('installed', OLD_NATIVE))
            self.assertEqual(self.config.read_bytes(), b'old configuration')
            self.restore.assert_not_called()
            sequence.append('native-verified')
            native_marker.unlink()
        def restore(unit, state):
            self.assertEqual(sequence, ['native-verified'])
            self.assertFalse(native_marker.exists())
            self.restore_listener(unit, state)
        with patch.object(installer, 'complete_native_rollback', side_effect=finish):
            self.restore.side_effect = restore
            installer._recover()
        self.assertTrue(self.restored)
        self.assertFalse(self.record.exists())

    def test_failed_native_identity_check_keeps_journal_and_never_starts_listener(self):
        native_marker = self.state / 'native-package-changing'
        native_marker.write_bytes(installer.NATIVE_MARKER_BYTES)
        with patch.object(installer, 'complete_native_rollback', side_effect=ValueError('native DSO mismatch')):
            with self.assertRaisesRegex(ValueError, 'native DSO mismatch'):
                installer._recover()
        self.restore.assert_not_called()
        self.assertTrue(native_marker.exists())
        self.assert_pending()

    def test_foreign_duplicate_or_malformed_package_entries_are_rejected(self):
        for entries in ([[NATIVE, OLD_NATIVE], [NATIVE, OLD_NATIVE]], [['unrelated-package', '1']],
                        [[APP]], [[APP, None]], {'hotstone-login': OLD_APP}):
            with self.subTest(entries=entries):
                value = json.loads(self.record.read_text())
                value['packages'] = entries
                installer.save(self.record, value)
                with self.assertRaisesRegex(ValueError, 'package recovery journal'):
                    installer._recover()
                self.assertEqual(self.packages.calls, [])
                self.assert_pending()

    def test_reconfiguration_does_not_clear_a_marker_from_an_unrelated_package_operation(self):
        self.journal([])
        installer._recover()
        self.assertEqual(self.packages.calls, [])
        self.assertTrue(self.marker.exists())

    def test_success_without_marker_is_idempotent(self):
        self.marker.unlink()
        installer._recover()
        self.assertFalse(self.record.exists())

    @unittest.skipUnless(os.geteuid() != 0 and shutil.which('dpkg') and shutil.which('dpkg-deb'),
                         'Requires non-root dpkg tools for a disposable database')
    def test_real_dpkg_exact_dependency_downgrade_in_disposable_root(self):
        # dpkg reads system configuration even with --root. Do not run this
        # optional test when local policy defines host commands around dpkg.
        configs = [Path('/etc/dpkg/dpkg.cfg'), *Path('/etc/dpkg/dpkg.cfg.d').glob('*')]
        if any(path.is_file() and re.search(r'^\s*(?:--)?(?:pre|post)-invoke(?:\s|=)', path.read_text(), re.M)
               for path in configs):
            self.skipTest('Host dpkg pre/post-invoke policy is configured')
        root = self.base / 'isolated-dpkg-root'
        database = root / 'var/lib/dpkg'
        for name in ('info', 'updates', 'triggers'):
            (database / name).mkdir(parents=True, exist_ok=True)
        (database / 'status').write_text('')
        transcript = []
        self.dpkg_transcript = transcript

        def isolated(args, **kwargs):
            if args[0] == 'dpkg':
                command = ['dpkg', '--force-not-root', '--no-triggers', '--root=' + str(root),
                           '--admindir=' + str(database), '--log=' + str(self.base / 'isolated-dpkg.log'), *args[1:]]
            elif args[0] == 'dpkg-query':
                command = ['dpkg-query', '--admindir=' + str(database), *args[1:]]
            else:
                raise AssertionError('Unexpected executable in isolated package test')
            options = {'capture_output': True, 'text': True, 'timeout': 15,
                       # dpkg looks up ldconfig, which ordinary Debian accounts lack in PATH.
                       'env': {**os.environ, 'LC_ALL': 'C',
                               'PATH': os.environ.get('PATH', os.defpath) + ':/usr/sbin:/sbin'}}
            options.update(kwargs)
            result = subprocess.run(command, **options)
            transcript.append((command, result.returncode, result.stdout, result.stderr))
            return result

        def build(name, version, dependency=''):
            package = self.base / ('fixture-' + name + '-' + version)
            control = package / 'DEBIAN'
            control.mkdir(parents=True)
            fields = f'Package: {name}\nVersion: {version}\nArchitecture: amd64\nMaintainer: Test <test@example.invalid>\nDescription: Disposable data-only test fixture\n'
            if dependency:
                fields += f'Depends: {NATIVE} (= {dependency})\n'
            (control / 'control').write_text(fields)
            payload = package / 'usr/share' / name
            payload.mkdir(parents=True)
            (payload / 'fixture-version').write_text(version + '\n')
            self.assertEqual({path.name for path in control.iterdir()}, {'control'})
            output = package.with_suffix('.deb')
            subprocess.run(['dpkg-deb', '--build', str(package), str(output)], check=True,
                           capture_output=True, text=True, timeout=15)
            return output

        previous_native = build(NATIVE, '1.0')
        previous_app = build(APP, '1.0', '1.0')
        new_native = build(NATIVE, '2.0')
        new_app = build(APP, '2.0', '2.0')
        isolated(['dpkg', '-i', str(new_native), str(new_app)], check=True)
        # Reproduce the original failure against the isolated database: the old
        # app cannot configure while the new, exactly incompatible native remains.
        failed = isolated(['dpkg', '-i', str(previous_app)], check=False)
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn('dependency problems', failed.stderr)
        self.journal([(NATIVE, '1.0'), (APP, '1.0')])
        shutil.copyfile(previous_native, self.stage / (NATIVE + '.previous.deb'))
        shutil.copyfile(previous_app, self.stage / (APP + '.previous.deb'))
        with patch.object(installer, 'run', side_effect=isolated), patch.object(installer, 'version_in_deb', REAL_VERSION), \
                patch.object(installer, 'package_status', REAL_STATUS):
            installer._recover()
            self.assertEqual(REAL_STATUS(NATIVE), ['installed', '1.0'])
            self.assertEqual(REAL_STATUS(APP), ['installed', '1.0'])
        self.assertFalse(self.marker.exists())
        self.assertTrue(all(any(arg == '--root=' + str(root) for arg in command)
                            for command, *_ in transcript if command[0] == 'dpkg'))


if __name__ == '__main__':
    unittest.main()
