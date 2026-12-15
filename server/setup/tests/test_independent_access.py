"""Last-access guard: proc/socket proof and one-use real-console consent policy."""
import io
import ipaddress
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SOURCE / 'src/hotstone-login'))
import setup_access as access


class IndependentAccessTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.proc = self.root / 'proc'; self.proc.mkdir()
        boot = self.proc / 'sys/kernel/random/boot_id'; boot.parent.mkdir(parents=True); boot.write_text('fixture-boot')
        self.state = self.root / 'state'; self.state.mkdir(mode=0o700)
        self.sshd = self.root / 'sshd'; self.sshd.write_text('root-owned daemon fixture'); self.sshd.chmod(0o700)
        (self.proc / '100').mkdir(); (self.proc / '100/exe').symlink_to(self.sshd)
        (self.proc / '300').mkdir(); (self.proc / '300/cmdline').write_bytes(b'/usr/bin/python3\0installer.py\0')
        self.helper = '/usr/lib/openssh/sshd-session'
        self.chain = [dict(pid=300, parent=200, session=200, tty=0, start=30, state='S', uids=(os.getuid(),)*4, executable='/usr/bin/python3'),
                      dict(pid=200, parent=100, session=200, tty=0, start=20, state='S', uids=(os.getuid(),)*4, executable=self.helper),
                      dict(pid=100, parent=1, session=100, tty=0, start=10, state='S', uids=(os.getuid(),)*4, executable=str(self.sshd))]
        self.properties = {'ssh.service': dict(LoadState='loaded', ActiveState='active', UnitFileState='enabled', MainPID='100', User='root'),
                           'ssh.socket': dict(LoadState='loaded', ActiveState='inactive', UnitFileState='disabled', MainPID='0', User='')}
        ip = ipaddress.ip_address
        self.sockets = {100: [dict(local=ip('0.0.0.0'), port=22, peer=ip('0.0.0.0'), peer_port=0, state='0A')],
                        200: [dict(local=ip('192.0.2.10'), port=22, peer=ip('198.51.100.40'), peer_port=55000, state='01')], 1: []}
        for name, value in {'OWNER': os.getuid(), 'PROC': self.proc, 'STATE': self.state, 'SSHD': self.sshd,
                            'SSH_HELPERS': frozenset((str(self.sshd), self.helper))}.items():
            context = patch.object(access, name, value); context.start(); self.addCleanup(context.stop)
        self.ancestry = patch.object(access, '_ancestry', side_effect=lambda: self.chain).start()
        patch.object(access, '_process', side_effect=lambda pid: next(item.copy() for item in self.chain if item['pid'] == pid)).start()
        patch.object(access, '_properties', side_effect=lambda unit: self.properties[unit]).start()
        patch.object(access, '_tcp_sockets', side_effect=lambda pid: self.sockets[pid]).start()
        patch.object(access, '_local_addresses', return_value={ip('192.0.2.10')}).start()
        self.addCleanup(patch.stopall)

    def test_external_authenticated_openssh_ancestry_is_accepted(self):
        proof = access.openssh_access()
        self.assertEqual(proof['kind'], 'openssh')
        self.assertEqual(proof['peer'], '198.51.100.40')

    def test_active_service_without_authenticated_caller_ancestry_is_insufficient(self):
        self.chain = self.chain[:1]
        with self.assertRaisesRegex(PermissionError, 'not started through'):
            access.openssh_access()

    def test_ssh_environment_variables_are_not_access_evidence(self):
        self.chain = self.chain[:1]
        with patch.dict(os.environ, {'SSH_CONNECTION': '198.51.100.40 55000 192.0.2.10 22', 'SSH_TTY': '/dev/pts/1'}), self.assertRaises(PermissionError):
            access.openssh_access()

    def test_loopback_and_same_host_ssh_do_not_count_as_independent(self):
        for peer in ('127.0.0.1', '::1', '192.0.2.10', '0.0.0.0', '224.0.0.1'):
            with self.subTest(peer=peer):
                self.sockets[200][0]['peer'] = ipaddress.ip_address(peer)
                with self.assertRaisesRegex(PermissionError, 'No external'):
                    access.openssh_access()

    def test_listener_and_persistent_autostart_are_both_required(self):
        for mode in ('disabled', 'enabled-runtime', 'static'):
            self.properties['ssh.service']['UnitFileState'] = mode
            with self.assertRaisesRegex(PermissionError, 'persistently'):
                access.openssh_access()
        self.properties['ssh.service']['UnitFileState'] = 'enabled'
        self.sockets[100] = []
        with self.assertRaisesRegex(PermissionError, 'listener'):
            access.openssh_access()

    def test_socket_activation_is_accepted_with_real_listener_and_service_ancestry(self):
        self.properties['ssh.service']['UnitFileState'] = 'static'
        self.properties['ssh.socket'].update(ActiveState='active', UnitFileState='enabled')
        self.assertEqual(access.openssh_access()['kind'], 'openssh')

    def test_open_connections_without_listening_service_are_not_enough(self):
        self.properties['ssh.service']['ActiveState'] = 'inactive'
        with self.assertRaisesRegex(PermissionError, 'not active'):
            access.openssh_access()

    def test_renamed_or_replaced_daemon_is_rejected(self):
        old = self.root / 'old-sshd'; old.write_text('older inode')
        (self.proc / '100/exe').unlink(); (self.proc / '100/exe').symlink_to(old)
        with self.assertRaisesRegex(PermissionError, 'replaced'):
            access.openssh_access()

    def test_pid_reuse_during_verification_is_rejected(self):
        with patch.object(access, '_process', return_value={**self.chain[-1], 'start': 999}), self.assertRaisesRegex(PermissionError, 'identity changed'):
            access.openssh_access()

    def test_console_guard_refuses_remote_ancestry_even_if_sshd_started_at_console(self):
        with patch.object(access.os, 'isatty', return_value=True), self.assertRaisesRegex(PermissionError, 'SSH pseudoterminal'):
            access.console_access()

    def test_migration_console_probe_is_read_only(self):
        proof = {'kind': 'console', 'session': 50, 'session_start': 123, 'console': '/dev/tty1', 'device': os.makedev(4,1)}
        with patch.object(access, 'openssh_access', side_effect=PermissionError('not SSH')), patch.object(access, 'console_access', return_value=proof):
            self.assertEqual(access.require_independent_access('migration'), proof)
        self.assertEqual(list(self.state.iterdir()), [])

    def test_missing_independent_access_is_clear_and_does_not_start_services(self):
        with patch.object(access, 'openssh_access', side_effect=PermissionError('not SSH')), patch.object(access, 'console_access', side_effect=PermissionError('not console')):
            with self.assertRaisesRegex(PermissionError, 'authorize-local-removal'):
                access.require_independent_access('migration')

    def test_removal_error_explains_automation_and_expiring_console_consent(self):
        with patch.object(access, 'openssh_access', side_effect=PermissionError('not SSH')), patch.object(access, '_consume_consent', side_effect=PermissionError('not console')):
            with self.assertRaises(PermissionError) as raised:
                access.require_independent_access('removal')
        message = str(raised.exception)
        self.assertIn('sudo hotstone-login-setup --authorize-local-removal', message)
        self.assertIn('five minutes', message)
        self.assertIn('same real console session', message)
        self.assertIn('Cron, configuration-management agents and HotStone sessions', message)
        self.assertIn('verified external OpenSSH connection', message)


class ConsoleConsentTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name); self.state = self.root / 'state'; self.state.mkdir(mode=0o700)
        self.proc = self.root / 'proc'; boot = self.proc / 'sys/kernel/random/boot_id'; boot.parent.mkdir(parents=True); boot.write_text('fixture-boot')
        self.proof = dict(kind='console', session=50, session_start=1200, console='/dev/tty1', device=os.makedev(4, 1))
        for name, value in {'OWNER': os.getuid(), 'STATE': self.state, 'PROC': self.proc}.items():
            context = patch.object(access, name, value); context.start(); self.addCleanup(context.stop)
        self.console = patch.object(access, 'console_access', side_effect=lambda **kwargs: self.proof.copy()).start()
        self.process = patch.object(access, '_process', return_value=dict(start=1200, tty=self.proof['device'], state='S')).start()
        patch.object(access, '_safe_print').start()
        self.addCleanup(patch.stopall)

    def issue(self, answer=None):
        with patch.object(sys, 'stdin', io.StringIO((answer if answer is not None else access.CONFIRMATION) + '\n')):
            return access.authorize_local_removal()

    def test_consent_requires_exact_confirmation_and_creates_private_file(self):
        with self.assertRaises(PermissionError): self.issue('yes')
        self.assertFalse((self.state / access.CONSENT_NAME).exists())
        self.issue()
        path = self.state / access.CONSENT_NAME
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(json.loads(path.read_text())['session'], 50)

    def test_consent_is_consumed_once_in_the_same_console_ancestry(self):
        self.issue()
        value = access._consume_consent()
        self.assertEqual(value['kind'], 'local-consent')
        self.console.assert_called_with(require_terminal=False)
        with self.assertRaises(FileNotFoundError): access._consume_consent()

    def test_other_console_cannot_use_consent(self):
        self.issue(); self.proof['session'] = 51
        with self.assertRaisesRegex(PermissionError, 'another console ancestry'):
            access._consume_consent()
        self.assertTrue((self.state / access.CONSENT_NAME).exists())

    def test_console_pid_reuse_cannot_use_consent(self):
        self.issue(); self.process.return_value['start'] = 1201
        with self.assertRaisesRegex(PermissionError, 'no longer live'):
            access._consume_consent()

    def test_consent_expires_and_cannot_be_extended_to_arbitrary_future(self):
        for expiry in (time.monotonic_ns() - 1, time.monotonic_ns() + 600_000_000_000):
            self.issue(); path = self.state / access.CONSENT_NAME
            value = json.loads(path.read_text()); value['expires'] = expiry; path.write_text(json.dumps(value))
            with self.assertRaisesRegex(PermissionError, 'expired'):
                access._consume_consent()

    def test_consent_from_previous_boot_is_rejected(self):
        self.issue(); (self.proc / 'sys/kernel/random/boot_id').write_text('different-boot')
        with self.assertRaisesRegex(PermissionError, 'expired'):
            access._consume_consent()

    def test_symlink_or_group_readable_consent_is_rejected(self):
        self.issue(); path = self.state / access.CONSENT_NAME
        path.chmod(0o640)
        with self.assertRaisesRegex(PermissionError, 'Untrusted'):
            access._consume_consent()
        path.unlink(); path.symlink_to(self.root / 'missing')
        with self.assertRaises(OSError): access._consume_consent()

    def test_lost_console_during_confirmation_leaves_no_consent(self):
        self.console.side_effect = [self.proof.copy(), {**self.proof, 'session': 51}]
        with self.assertRaisesRegex(PermissionError, 'changed during'):
            self.issue()
        self.assertFalse((self.state / access.CONSENT_NAME).exists())

    def test_unknown_or_malformed_consent_does_not_authorize_removal(self):
        self.issue(); path = self.state / access.CONSENT_NAME; path.write_text('[]')
        with self.assertRaises(PermissionError): access._consume_consent()


class ProcSocketParsingTests(unittest.TestCase):
    def test_tcp_addresses_decode_kernel_host_endian_words(self):
        self.assertEqual(access._address('0100007F:0016'), (ipaddress.ip_address('127.0.0.1'), 22))
        self.assertEqual(access._address('00000000000000000000000001000000:0016'), (ipaddress.ip_address('::1'), 22))

    def test_only_socket_inodes_owned_by_the_process_are_used(self):
        with tempfile.TemporaryDirectory() as temp:
            proc = Path(temp); fd = proc / '10/fd'; fd.mkdir(parents=True); (fd / '3').symlink_to('socket:[123]')
            net = proc / '10/net'; net.mkdir()
            (net / 'tcp').write_text('sl local_address rem_address st tx rx tr tm retr uid timeout inode\n'
                '0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 123\n'
                '1: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 999\n')
            with patch.object(access, 'PROC', proc):
                sockets = access._tcp_sockets(10)
            self.assertEqual(len(sockets), 1)
            self.assertEqual(sockets[0]['port'], 22)


if __name__ == '__main__':
    unittest.main()
