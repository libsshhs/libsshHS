"""Interactive session example using a pinned host key and an OpenSSH Ed25519 identity."""
import argparse
import codecs
import contextlib
import ctypes as C
import getpass
import os
import runpy
import select
import socket
import struct
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

api = runpy.run_path(str(Path(__file__).with_name("hotstone-sk-client.py")))


class Request(C.Structure):
    _fields_ = [("size", C.c_size_t), ("service", C.c_uint32), ("argument", C.c_char_p),
                ("terminal", C.c_char_p), ("columns", C.c_uint32), ("rows", C.c_uint32),
                ("pixel_width", C.c_uint32), ("pixel_height", C.c_uint32),
                ("modes", C.c_char_p), ("modes_length", C.c_size_t)]


class DirectoryChannel:
    """A managed SFTP directory channel in the list of SSH session requests."""

    def __init__(self, depth=4):
        if not 1 <= depth <= 16:
            raise ValueError("SFTP directory depth must be 1..16")
        self.depth = depth


def drive(library, user, host, key, requests, read, write, handle, window=32768):
    lib = api["load_api"](library)
    lib.libsshHS_client_add_session.argtypes = [C.c_void_p, C.POINTER(Request), C.c_uint32]
    key_type, config_type = api["KEY"], api["Config"]
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    cfg = config_type(C.sizeof(config_type), user.encode(), None,
                      key_type.from_buffer_copy(host), key_type.from_buffer_copy(public), 1)
    ctx = lib.libsshHS_client_new()
    if not ctx:
        raise MemoryError("Could not allocate SSH client")
    try:
        for request in requests:
            if isinstance(request, DirectoryChannel):
                add = lib.libsshHS_client_add_directory_channel
                add.argtypes = [C.c_void_p, C.c_uint32, C.c_uint32]
                result = add(ctx, request.depth, window)
            else:
                request.size = C.sizeof(Request)
                result = lib.libsshHS_client_add_session(ctx, C.byref(request), window)
            if result:
                raise ValueError("Invalid session request")
        policy = api["Policy"](size=C.sizeof(api["Policy"]))
        if lib.libsshHS_client_configure(ctx, C.byref(policy)) or lib.libsshHS_client_start(ctx, C.byref(cfg)):
            raise ValueError("Invalid SSH configuration")
        event = api["Event"]()
        while True:
            kind = lib.libsshHS_client_next(ctx, C.byref(event))
            if kind == 0:
                return
            if kind < 0:
                raise RuntimeError(f"SSH session failed ({kind})")
            answer = b""
            if kind == 1:
                answer = read(event.length)
                if not answer:
                    raise EOFError("Transport closed before the channel completed")
            elif kind == 2:
                write(C.string_at(event.data, event.length))
            elif kind == 3:
                answer = key.sign(C.string_at(event.data, event.length))
            elif kind != 4:  # TRUST follows verification of the configured host key.
                data = C.string_at(event.data, event.length)
                answer = handle(kind, event.value, data)
            if lib.libsshHS_client_reply(ctx, answer, len(answer)):
                raise RuntimeError(f"Invalid application reply to event {kind}")
    finally:
        lib.libsshHS_client_free(ctx)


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
            tty.setraw(fd)
            yield
        finally:
            termios.tcsetattr(fd, termios.TCSADRAIN, old)


class Console:
    def __init__(self, sock, pty):
        self.sock, self.pty = sock, pty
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
        if kind in (15, 16):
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--library", type=Path, required=True)
    parser.add_argument("--identity", type=Path, required=True)
    parser.add_argument("--ask-passphrase", action="store_true")
    parser.add_argument("--host-key", type=Path, required=True, help="trusted Ed25519 host public key")
    parser.add_argument("--user", required=True)
    parser.add_argument("--port", type=int, default=22)
    parser.add_argument("--pty", action=argparse.BooleanOptionalAction, default=None)
    service = parser.add_mutually_exclusive_group()
    service.add_argument("--exec", dest="command")
    service.add_argument("--subsystem")
    parser.add_argument("host")
    args = parser.parse_args()
    secret = getpass.getpass("Identity passphrase: ").encode() if args.ask_passphrase else None
    key = serialization.load_ssh_private_key(args.identity.read_bytes(), password=secret)
    if not isinstance(key, Ed25519PrivateKey):
        parser.error("An Ed25519 identity is required")
    host_key = api["read_public"](args.host_key, b"ssh-ed25519")[1]
    kind, arg = ((2, args.command) if args.command is not None else
                 (3, args.subsystem) if args.subsystem is not None else (1, None))
    pty = args.pty if args.pty is not None else kind == 1 and sys.stdin.isatty() and sys.stdout.isatty()
    with socket.create_connection((args.host, args.port)) as sock, raw_terminal(pty):
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        console = Console(sock, pty)
        request = Request(service=kind, argument=arg.encode() if arg is not None else None,
                          terminal=(os.environ.get("TERM") or "xterm").encode() if pty else None,
                          columns=console.size[0], rows=console.size[1])
        drive(args.library, args.user, host_key, key, [request], sock.recv, sock.sendall, console.event)
        return console.status


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, RuntimeError, EOFError) as error:
        sys.exit(str(error))
