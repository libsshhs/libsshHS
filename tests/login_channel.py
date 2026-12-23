"""Check the login service's channel adapter without a network connection."""
import os
import pwd
import struct
import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "server/login"))

from channel import Channel, resize


def string(value):
    return struct.pack(">I", len(value)) + value


def request(modes=b"\0", name=b"xterm"):
    return string(name) + struct.pack(">4I", 80, 24, 0, 0) + string(modes)


class ChannelTests(unittest.TestCase):
    def setUp(self):
        self.channel = Channel()
        self.addCleanup(self.channel.close)
        self.account = pwd.struct_passwd(("qa", "x", os.getuid(), os.getgid(), "", "/", "/bin/sh"))

    def start(self, command):
        return self.channel.start(2, command, self.account, {"PATH": "/usr/bin:/bin"})

    def result(self):
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if answer := self.channel.produce(1024):
                return answer
            time.sleep(.01)
        self.fail("The command did not end")

    def test_unnamed_realtime_signal_is_reported_instead_of_ending_the_connection(self):
        self.assertTrue(self.start(b"kill -36 $$"))
        self.assertEqual(self.result(), b"\x03" + string(b"signal-36@hotstone.local") + bytes(9))

    def test_named_signal_and_exit_status_keep_their_encoding(self):
        self.assertTrue(self.start(b"kill -TERM $$"))
        self.assertEqual(self.result(), b"\x03" + string(b"TERM") + bytes(9))
        other = Channel()
        self.addCleanup(other.close)
        self.channel = other
        self.assertTrue(self.start(b"exit 23"))
        self.assertEqual(self.result(), struct.pack(">BI", 0, 23))

    def test_one_channel_starts_one_command_without_embedded_nul(self):
        self.assertFalse(self.start(b"true\0false"))
        self.assertTrue(self.start(b"true"))
        self.assertFalse(self.start(b"true"))

    def test_terminal_requests_are_checked_before_use(self):
        self.channel.pty(request(b"\x35\0\0\0\0\0"))  # ECHO off
        self.assertEqual(self.channel.term, "xterm")
        unnamed = Channel()
        self.addCleanup(unnamed.close)
        unnamed.pty(request(name=b""))  # ssh -tt without TERM
        self.assertEqual(unnamed.term, "")
        for body in (b"", request()[:-1], request() + b"\0", request(b"\x35\0"),
                     struct.pack(">I", 0xffffffff) + bytes(40)):
            with self.subTest(body=body), self.assertRaises(ValueError):
                Channel().pty(body)
        with self.assertRaises(ValueError):
            resize(self.channel.master, bytes(15))


if __name__ == "__main__":
    unittest.main()
