"""Isolated process/runtime files for authenticated-session provenance tests."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import session_evidence as evidence


class EvidenceFixture:
    def __init__(self, root):
        self.root = Path(root)
        self.proc = self.root / 'proc'
        self.directory = self.root / 'run/hotstone-login/sessions'
        self.directory.mkdir(mode=0o700, parents=True)
        self.directory.parent.chmod(0o700)
        self.boot = '11111111-2222-4333-8444-555555555555'
        boot = self.proc / 'sys/kernel/random/boot_id'
        boot.parent.mkdir(parents=True)
        boot.write_text(self.boot + '\n')
        self.service = {'MainPID': '20', 'User': 'root', 'ActiveState': 'active', 'LoadState': 'loaded',
                        'InvocationID': 'abababababab4bab8bababababababab'}
        self.account = SimpleNamespace(pw_name='alice', pw_uid=1000)
        # installer -> sudo -> login shell -> PAM monitor -> broker -> supervisor.
        self.process(50, 49)
        self.process(49, 45, exe='/usr/bin/sudo', args=['sudo', 'hotstone-login-setup'])
        self.process(45, 40, uid=1000, exe='/usr/bin/bash', args=['-bash'])
        self.process(40, 30, args=['python3', '-I', '-B', '/usr/lib/hotstone-login/session_runner.py', '6'])
        self.process(30, 20, args=['python3', '-I', '-B', '/usr/lib/hotstone-login/login_server.py', '--connection'],
                     cgroup='/system.slice/hotstone-login.service')
        self.process(20, 1, args=['python3', '-I', '-B', '/usr/lib/hotstone-login/login_server.py'],
                     cgroup='/system.slice/hotstone-login.service')
        self.value = {'connection': 'cccccccccccc4ccc8ccccccccccccccc', 'user': 'alice', 'uid': 1000,
                      'peer': '203.0.113.42', 'boot': self.boot, 'usec': 2000,
                      'invocation': self.service['InvocationID'], 'pid': 40, 'start_ticks': 4000}
        self.record()

    def process(self, pid, parent, *, uid=0, ticks=None, state='S', exe='/usr/bin/python3.12',
                args=None, cgroup='/user.slice/user-1000.slice/session-9.scope'):
        base = self.proc / str(pid)
        base.mkdir(exist_ok=True)
        fields = [state, str(parent), *(['0'] * 17), str(pid * 100 if ticks is None else ticks)]
        (base / 'stat').write_text(f'{pid} (a process ) name) ' + ' '.join(fields) + '\n')
        uids = [uid] * 4 if isinstance(uid, int) else uid
        (base / 'status').write_text('Name:\tfixture\nUid:\t' + '\t'.join(map(str, uids)) + '\n')
        link = base / 'exe'
        if link.is_symlink():
            link.unlink()
        link.symlink_to(exe)
        (base / 'cmdline').write_bytes(b'\0'.join(item.encode() for item in (args or ['python3', 'installer.py'])))
        (base / 'cgroup').write_text('0::' + cgroup + '\n')

    def record(self, pid=40, **changes):
        value = {**self.value, 'pid': pid, 'start_ticks': pid * 100, **changes}
        path = self.directory / (str(pid) + '.json')
        path.write_text(json.dumps(value))
        path.chmod(0o600)
        return value

    def patches(self):
        stack = ExitStack()
        for key, value in (('DIRECTORY', self.directory), ('PROC', self.proc),
                            ('_ROOT', self.root), ('_OWNER', os.getuid())):
            stack.enter_context(patch.object(evidence, key, value))
        stack.enter_context(patch.object(evidence.pwd, 'getpwnam', side_effect=self.account_lookup))
        return stack

    def account_lookup(self, name):
        if name != self.account.pw_name:
            raise KeyError(name)
        return self.account
