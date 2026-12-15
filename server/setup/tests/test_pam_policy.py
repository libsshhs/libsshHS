"""Local PAM conffiles stay intact while unsafe/ambiguous stacks fail closed."""
import os
from pathlib import Path
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / 'src' / 'hotstone-login'
sys.path.insert(0, str(SOURCE))
import pam_policy as policy


class PamPolicyTests(unittest.TestCase):
    def setUp(self):
        # The real service is paired with the relevant Debian PAM profile
        # output, including bracket controls and sshd's skip exception.
        self.files = {
            'hotstone-login': (SOURCE.parents[1] / 'packaging/pam.d/hotstone-login').read_text(),
            'common-account': 'account [success=1 new_authtok_reqd=done default=ignore] pam_unix.so\n'
                              'account requisite pam_deny.so\naccount required pam_permit.so\n',
            'common-session': 'session [default=1] pam_permit.so\n'
                              'session requisite pam_deny.so\n'
                              'session required pam_permit.so\n'
                              'session optional pam_unix.so\n'
                              '-session optional pam_systemd.so\n'
                              'session optional pam_wtmpdb.so skip_if=sshd\n',
        }

    def validate(self):
        return policy.validate_pam_policy(_read=self.files.__getitem__)

    def test_packaged_service_uses_one_debian_common_session_module_without_rewriting(self):
        before = dict(self.files)
        result = self.validate()
        self.assertEqual(result['auth'], 'pam_deny.so')
        self.assertEqual(result['wtmpdb']['file'], 'common-session')
        self.assertEqual(self.files, before)

    def test_unrelated_pam_authentication_cannot_be_permissive_or_skippable(self):
        original = self.files['hotstone-login']
        for replacement in ('auth required pam_permit.so', 'auth optional pam_deny.so',
                            'auth [default=ignore] pam_deny.so',
                            'auth sufficient pam_permit.so\nauth required pam_deny.so'):
            with self.subTest(replacement=replacement):
                self.files['hotstone-login'] = original.replace(
                    'auth       required     pam_deny.so', replacement)
                with self.assertRaises(PermissionError):
                    self.validate()

    def test_missing_disabled_or_duplicate_accounting_is_rejected(self):
        original = self.files['common-session']
        for replacement in ('', 'session optional pam_wtmpdb.so skip_if=hotstone-login\n',
                            'session optional pam_wtmpdb.so skip_if=sshd,hotstone-login,login\n',
                            'session optional pam_wtmpdb.so\nsession optional pam_wtmpdb.so\n'):
            with self.subTest(replacement=replacement):
                self.files['common-session'] = replacement
                with self.assertRaises(PermissionError):
                    self.validate()
        self.files['common-session'] = original
        self.files['hotstone-login'] += '\nsession optional pam_wtmpdb.so\n'
        with self.assertRaises(PermissionError):
            self.validate()

    def test_session_include_and_substack_are_expanded_instead_of_double_counted(self):
        self.files['common-session'] = 'session include local-history\n'
        self.files['local-history'] = 'session substack local-accounting\n'
        self.files['local-accounting'] = 'session optional pam_wtmpdb.so skip_if=sshd\n'
        self.assertEqual(self.validate()['wtmpdb']['file'], 'local-accounting')
        self.files['common-session'] += '@include local-history\n'
        with self.assertRaises(PermissionError):
            self.validate()

    def test_skipped_duplicate_does_not_count_as_active_but_database_options_still_checked(self):
        self.files['hotstone-login'] += '\nsession optional pam_wtmpdb.so skip_if=hotstone-login\n'
        self.validate()
        self.files['hotstone-login'] += 'session optional pam_wtmpdb.so skip_if=hotstone-login database=/tmp/fake\n'
        with self.assertRaises(PermissionError):
            self.validate()

    def test_only_standard_history_database_and_known_module_controls_are_accepted(self):
        for entry in ('session sufficient pam_wtmpdb.so',
                      'session [success=1 default=ignore] pam_wtmpdb.so',
                      'session optional pam_wtmpdb.so database=/tmp/forged.db',
                      'session optional pam_wtmpdb.so future_unknown_option'):
            with self.subTest(entry=entry):
                self.files['common-session'] = entry + '\n'
                with self.assertRaises(PermissionError):
                    self.validate()
        self.files['common-session'] = ('session required pam_wtmpdb.so silent debug '
                                        'database=/var/log/wtmp.db skip_if=sshd\n')
        self.validate()

    def test_include_whitespace_comments_and_continuations_are_supported(self):
        self.files['hotstone-login'] = self.files['hotstone-login'].replace(
            '@include common-session', '@include\tcommon-session # local comment')
        self.files['common-session'] = ('session optional pam_wtmpdb.so ' + chr(92) + '\n'
                                        '            skip_if=sshd\n')
        self.validate()

    def test_cycles_traversal_and_ambiguous_include_arguments_are_rejected(self):
        for text in ('@include hotstone-login\n', '@include ../other\n',
                     '@include /tmp/other\n', '@include extra argument\n',
                     'session include common-account extra\n'):
            with self.subTest(text=text):
                self.files['common-session'] = text
                with self.assertRaises(ValueError):
                    self.validate()

    def test_bounded_text_and_nested_includes_fail_closed(self):
        for text in ('#' * 65537, 'session optional pam_wtmpdb.so\x00\n'):
            with self.subTest(kind='oversized' if len(text) > 65536 else 'nul'):
                self.files['common-session'] = text
                with self.assertRaises(ValueError):
                    self.validate()
        self.files['common-session'] = '@include level1\n'
        for index in range(1, 18):
            self.files[f'level{index}'] = f'@include level{index + 1}\n'
        with self.assertRaises(ValueError):
            self.validate()


class PolicyPathTrustTests(unittest.TestCase):
    def test_only_root_owned_protected_regular_single_link_files_are_accepted(self):
        good = dict(st_uid=0, st_gid=0, st_nlink=1, st_mode=stat.S_IFREG | 0o644)
        with patch.object(policy, '_trusted_parents'), patch.object(Path, 'lstat', return_value=SimpleNamespace(**good)):
            self.assertEqual(policy._trusted_file(Path('/etc/pam.d/hotstone-login'))[0],
                             Path('/etc/pam.d/hotstone-login'))
        for changed in ({'st_uid': 1000}, {'st_nlink': 2}, {'st_mode': stat.S_IFREG | 0o664},
                        {'st_mode': stat.S_IFREG | 0o646}, {'st_mode': stat.S_IFIFO | 0o600}):
            with self.subTest(changed=changed), patch.object(policy, '_trusted_parents'), \
                    patch.object(Path, 'lstat', return_value=SimpleNamespace(**(good | changed))):
                with self.assertRaises(PermissionError):
                    policy._trusted_file(Path('/var/log/wtmp.db'))

    def test_parent_symlinks_non_root_and_shared_write_directories_are_rejected(self):
        for info in (SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=0),
                     SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=1000),
                     SimpleNamespace(st_mode=stat.S_IFDIR | 0o775, st_uid=0),
                     SimpleNamespace(st_mode=stat.S_IFDIR | 0o1777, st_uid=0)):
            with self.subTest(info=info), patch.object(Path, 'lstat', return_value=info):
                with self.assertRaises(PermissionError):
                    policy._trusted_parents(Path('/var/log/wtmp.db'))

    def test_untrusted_symlink_and_relative_paths_are_rejected(self):
        with patch.object(policy, '_trusted_parents'), patch.object(Path, 'lstat', return_value=
                SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=1000)):
            with self.assertRaises(PermissionError):
                policy._trusted_file(Path('/var/log/wtmp.db'))
        with self.assertRaises(ValueError):
            policy._trusted_file(Path('wtmp.db'))

    def test_root_symlink_target_is_checked_without_following_untrusted_intermediate_links(self):
        linked = SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=0)
        regular = SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_uid=0, st_nlink=1)
        source, target = Path('/var/log/wtmp.db'), Path('/var/lib/wtmpdb/history.db')
        with patch.object(policy, '_trusted_parents') as parents, \
                patch.object(Path, 'lstat', side_effect=[linked, regular]), \
                patch.object(os, 'readlink', return_value='../lib/wtmpdb/history.db'):
            self.assertEqual(policy._trusted_file(source), (target, regular))
            self.assertEqual([call.args[0] for call in parents.call_args_list], [source, target])
        untrusted = SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=1000)
        with patch.object(policy, '_trusted_parents'), \
                patch.object(Path, 'lstat', side_effect=[linked, untrusted]), \
                patch.object(os, 'readlink', return_value=str(target)), self.assertRaises(PermissionError):
            policy._trusted_file(source)

    def test_cyclic_symlinks_are_bounded(self):
        linked = SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=0)
        with patch.object(policy, '_trusted_parents'), \
                patch.object(Path, 'lstat', return_value=linked), \
                patch.object(os, 'readlink', return_value='/var/log/wtmp.db'), \
                self.assertRaises(PermissionError):
            policy._trusted_file(Path('/var/log/wtmp.db'))

    def test_regular_pam_read_uses_nofollow_and_detects_replacement(self):
        with tempfile.TemporaryDirectory(prefix='hotstone-policy-read-') as name:
            target = Path(name) / 'service'
            target.write_text('auth required pam_deny.so\n')
            before = target.stat()
            with patch.object(policy, '_trusted_file', return_value=(target, before)):
                self.assertEqual(policy._read_pam_file('service'), target.read_text())
                forged = SimpleNamespace(st_dev=before.st_dev, st_ino=before.st_ino + 1,
                                         st_size=before.st_size)
                with patch.object(os, 'fstat', return_value=forged), self.assertRaises(PermissionError):
                    policy._read_pam_file('service')


if __name__ == '__main__':
    unittest.main()
