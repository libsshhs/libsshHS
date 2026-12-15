"""Actual same-UID helper execution; credentials are deliberately not emulated.

Only Popen's privileged credential-change arguments are removed in this Linux
fixture. The production stdin/session options reach an actual child process.
"""
import json
import os
from pathlib import Path
import pwd
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src/hotstone-login'))
import installer
import setup_runtime


class SetupSubprocessTests(unittest.TestCase):
    def test_helpers_have_no_controlling_terminal_and_preserve_explicit_pipe(self):
        account = pwd.getpwuid(os.getuid())
        with tempfile.TemporaryDirectory() as name:
            script = Path(name) / 'helper.py'
            script.write_text('''import json,os,sys
try:
    fd=os.open('/dev/tty', os.O_RDWR); os.close(fd); has_tty=True
except OSError:
    has_tty=False
print(json.dumps(dict(pid=os.getpid(),sid=os.getsid(0),tty=has_tty,stdin_tty=os.isatty(0),data=sys.stdin.read())))
''')
            def execute(args, **options):
                for key in ('user', 'group', 'extra_groups', 'cancellable'):
                    options.pop(key, None)
                return subprocess.run(args, **options)
            with patch.object(installer, 'HERE', Path(name)), patch.object(installer, 'run', side_effect=execute):
                for data in (None, b'public-key-input\n'):
                    result = installer.as_user(account, script.name, [], data=data, capture=True)
                    found = json.loads(result.stdout)
                    self.assertEqual(found['pid'], found['sid'])
                    self.assertNotEqual(found['sid'], os.getsid(0))
                    self.assertFalse(found['tty'])
                    self.assertFalse(found['stdin_tty'])
                    self.assertEqual(found['data'], '' if data is None else data.decode())
