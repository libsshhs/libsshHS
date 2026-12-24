"""PTY requests with and without a client TERM value (F-01)."""
from pathlib import Path
import struct
import sys
import unittest

SOURCE = Path(__file__).resolve().parents[1] / "src/hotstone-login"
sys.path.insert(0, str(SOURCE))

from channel import Channel
from hotstone_logind import channel_event


def pty_body(name):
    # Native server encoding: SSH string name, four u32 dimensions, SSH string modes.
    return (struct.pack(">I", len(name)) + name + struct.pack(">4I", 80, 24, 0, 0)
            + struct.pack(">I", 1) + b"\x00")


class Recorder(Channel):
    started = []

    def start(self, service, arg, account, env, banner):
        Recorder.started.append(dict(env))
        return True


class TerminalRequestTests(unittest.TestCase):
    def setUp(self):
        Recorder.started = []

    def run_shell(self, name):
        channels = {}
        try:
            reply = channel_event(channels, 31, 0, pty_body(name), None, {"TERM": "inherited", "LANG": "C"},
                                  b"", factory=Recorder)
            self.assertEqual(reply, b"\x01")
            reply = channel_event(channels, 33, 0, b"\x02true", None, {"TERM": "inherited", "LANG": "C"},
                                  b"", factory=Recorder)
            self.assertEqual(reply, b"\x01")
            return Recorder.started[-1]
        finally:
            for channel in channels.values():
                channel.close()

    def test_named_terminal_sets_term_and_tty(self):
        env = self.run_shell(b"xterm-256color")
        self.assertEqual(env["TERM"], "xterm-256color")
        self.assertRegex(env["SSH_TTY"], r"^/dev/pts/[0-9]+$")

    def test_empty_terminal_name_allocates_a_pty_without_term(self):
        env = self.run_shell(b"")
        self.assertNotIn("TERM", env)
        self.assertRegex(env["SSH_TTY"], r"^/dev/pts/[0-9]+$")
        self.assertEqual(env["LANG"], "C")


if __name__ == "__main__":
    unittest.main()
