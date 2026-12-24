"""Terminal I/O for a libsshHS client session on Linux or Windows."""
import codecs
import contextlib
import ctypes as C
import os
import select
import struct
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from login_keys import fingerprint


def login_banner(server, host_key, user):
    def display(value):
        return "".join(ch if ch.isprintable() else "\ufffd" for ch in value)

    template = Path(__file__).with_name("login_banner.txt").read_text(encoding="ascii")
    verified = fingerprint(Ed25519PublicKey.from_public_bytes(host_key))
    return template.format(display(server), verified, display(user))


class ServerBanner:
    """Write RFC 4252 banner text from the server to stderr without terminal controls.

    show() receives each newly arrived part of the banner. Line breaks and tabs
    remain; every other control or invisible formatting character becomes U+FFFD,
    so the server cannot move the cursor, retitle the window or hide text.
    """

    def __init__(self, raw):
        self.newline = "\r\n" if raw else "\n"
        self.decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")

    @staticmethod
    def clean(text):
        text = text.replace("\r\n", "\n").replace("\r", "\n")
        return "".join(ch if ch in "\n\t" or ch.isprintable() else "�" for ch in text)

    def show(self, data):
        text = self.clean(self.decoder.decode(data))
        if not text:
            return
        if not text.endswith("\n"):
            text += "\n"  # Keep the session's own output on a separate line.
        sys.stderr.buffer.write(text.replace("\n", self.newline).encode("utf-8"))
        sys.stderr.buffer.flush()


@contextlib.contextmanager
def raw_terminal(enabled):
    if not enabled or not sys.stdin.isatty():
        yield
    elif os.name == "nt":
        import msvcrt
        from ctypes import wintypes
        kernel = C.WinDLL("kernel32", use_last_error=True)
        kernel.GetConsoleMode.argtypes = [wintypes.HANDLE, C.POINTER(wintypes.DWORD)]
        kernel.SetConsoleMode.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        with contextlib.ExitStack() as stack:
            for stream, clear, flags in ((sys.stdin, 7, 0x200), (sys.stdout, 0, 4)):
                if not stream.isatty():
                    continue
                handle = msvcrt.get_osfhandle(stream.fileno())
                previous = wintypes.DWORD()
                if not kernel.GetConsoleMode(handle, C.byref(previous)):
                    raise C.WinError(C.get_last_error())
                if not kernel.SetConsoleMode(handle, previous.value & ~clear | flags):
                    raise C.WinError(C.get_last_error())
                stack.callback(kernel.SetConsoleMode, handle, previous.value)
            yield
    else:
        import termios
        import tty
        fd = sys.stdin.fileno()
        old = termios.tcgetattr(fd)
        try:
            tty.setraw(fd, termios.TCSANOW)
            yield
        finally:
            termios.tcsetattr(fd, termios.TCSADRAIN, old)


class Console:
    def __init__(self, sock, pty, login=None):
        self.sock, self.pty = sock, pty
        self.login = login if sys.stdin.isatty() and sys.stdout.isatty() else None
        self.size = self.dimensions()
        self.pending = b""
        self.eof = False
        self.status = 255
        if os.name == "nt":
            import msvcrt
            from ctypes import wintypes
            self.input_handle = msvcrt.get_osfhandle(sys.stdin.fileno())
            self.kernel = C.WinDLL("kernel32", use_last_error=True)
            self.kernel.GetFileType.argtypes = [wintypes.HANDLE]
            self.kernel.PeekNamedPipe.argtypes = [wintypes.HANDLE, C.c_void_p, wintypes.DWORD, C.c_void_p,
                                                  C.POINTER(wintypes.DWORD), C.c_void_p]
            self.pipe = self.kernel.GetFileType(self.input_handle) == 3
            self.decoder = codecs.getincrementaldecoder("utf-16-le")(errors="replace")

    @staticmethod
    def dimensions():
        try:
            return tuple(os.get_terminal_size(sys.stdout.fileno()))
        except OSError:
            return (80, 24)

    def read_keyboard(self):
        """Return at most one available chunk; an empty chunk marks EOF."""
        limit = 4096
        if os.name != "nt":
            if not select.select([sys.stdin], [], [], 0)[0]:
                return None
        elif sys.stdin.isatty():
            import msvcrt
            if not msvcrt.kbhit():
                return None
            key = msvcrt.getwch()
            if key in ("\0", "\xe0"):
                # The Windows CRT reports navigation keys as two-character scan codes.
                return {71: b"\x1b[H", 72: b"\x1b[A", 73: b"\x1b[5~", 75: b"\x1b[D",
                        77: b"\x1b[C", 79: b"\x1b[F", 80: b"\x1b[B", 81: b"\x1b[6~",
                        82: b"\x1b[2~", 83: b"\x1b[3~"}.get(ord(msvcrt.getwch()))
            text = self.decoder.decode(key.encode("utf-16-le", errors="surrogatepass"))
            return text.encode("utf-8") if text else None
        elif self.pipe:
            from ctypes import wintypes
            available = wintypes.DWORD()
            if not self.kernel.PeekNamedPipe(self.input_handle, None, 0, None, C.byref(available), None):
                if C.get_last_error() in (109, 232):  # closed pipe
                    return b""
                raise C.WinError(C.get_last_error())
            if not available.value:
                return None
            limit = min(limit, available.value)
        return os.read(sys.stdin.fileno(), limit)

    def event(self, kind, ident, data):
        if kind == 39 and self.login is not None:  # CHANNEL_STARTED, after authentication and shell acceptance.
            banner = login_banner(*self.login)
            if self.pty or os.name == "nt":
                banner = banner.replace("\n", "\r\n")
            sys.stdout.buffer.write(banner.encode("utf-8"))
            sys.stdout.buffer.flush()
            self.login = None
        elif kind in (15, 16):
            output = (sys.stdout if kind == 15 else sys.stderr).buffer
            output.write(data)
            output.flush()
            return struct.pack(">I", len(data)) if data else b""
        elif kind == 38:
            channel, capacity, _ = struct.unpack(">III", data)
            while True:
                size = self.dimensions()
                if self.pty and self.size != size:
                    self.size = size
                    return struct.pack(">B5I", 4, channel, *size, 0, 0)
                if not self.pending and not self.eof:
                    chunk = self.read_keyboard()
                    if chunk == b"":
                        self.eof = True
                        return struct.pack(">BI", 3, channel)
                    if chunk:
                        self.pending = chunk
                if self.pending and capacity:
                    chunk, self.pending = self.pending[:capacity], self.pending[capacity:]
                    return struct.pack(">BI", 2, channel) + chunk
                if select.select([self.sock], [], [], .02)[0]:
                    return b"\x01"
        elif kind == 40:
            print(f"SSH request refused: {data.decode('ascii')}", file=sys.stderr)
        elif kind == 17 and data:
            self.status = int.from_bytes(data, "big")
        return b""
