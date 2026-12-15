"""Independent broker failure cleanup and refusal of the legacy production path."""
import errno
import os
from pathlib import Path
import pwd
import subprocess
import sys
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / 'src/hotstone-login'
sys.path.insert(0, str(SOURCE))
import login_server
import listener_config


class BrokerIntegrationTests(unittest.TestCase):
    def test_failed_monitor_spawn_closes_both_private_pipe_descriptors(self):
        descriptors = os.pipe()
        account = pwd.getpwuid(os.getuid())
        with patch.object(login_server.os, 'pipe', return_value=descriptors), \
             patch.object(login_server.sp, 'Popen', side_effect=OSError(errno.EAGAIN, 'fixture process limit')):
            with self.assertRaises(OSError):
                login_server.launch_session({}, ['/bin/true'], '/bin/true', account, {}, 0, 1, 2)
        for fd in descriptors:
            with self.assertRaises(OSError) as caught:
                os.fstat(fd)
            self.assertEqual(caught.exception.errno, errno.EBADF)

    def test_old_production_entrypoint_requires_explicit_loopback_test_mode(self):
        result = subprocess.run([sys.executable, '-I', '-B', SOURCE / 'hotstone_logind.py'],
                                stdin=subprocess.DEVNULL, capture_output=True, timeout=5)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b'legacy worker is retired', result.stderr)

    def test_old_listener_configuration_cannot_recreate_unisolated_service(self):
        with self.assertRaisesRegex(RuntimeError, 'bypasses transport isolation'):
            listener_config.configure(Path('/nonexistent/never-written'), 'hotstone-login', 'user', '127.0.0.1', 2223)
