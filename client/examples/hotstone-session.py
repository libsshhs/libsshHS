"""Interactive session example using a pinned host key and an OpenSSH Ed25519 identity."""
import argparse
import ctypes as C
import getpass
import os
import runpy
import socket
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE if (HERE / "hotstone_console.py").is_file() else HERE.parent / "login"))
from hotstone_console import Console, ServerBanner, raw_terminal

api = runpy.run_path(str(HERE / "hotstone-sk-client.py"))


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


def drive(library, user, host, key, requests, read, write, handle, window=32768, banner=None):
    lib = api["load_api"](library)
    lib.libsshHS_client_add_session.argtypes = [C.c_void_p, C.POINTER(Request), C.c_uint32]
    try:
        auth_banner = lib.libsshHS_client_auth_banner
        auth_banner.restype, auth_banner.argtypes = C.c_void_p, [C.c_void_p, C.POINTER(C.c_size_t)]
    except AttributeError:  # Libraries released before the banner accessor.
        auth_banner = None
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
        shown = 0
        while True:
            kind = lib.libsshHS_client_next(ctx, C.byref(event))
            if banner is not None and auth_banner is not None:
                # RFC 4252 text from the server, also available before a refusal.
                length = C.c_size_t()
                data = auth_banner(ctx, C.byref(length))
                if data and length.value > shown:
                    banner(C.string_at(data + shown, length.value - shown))
                    shown = length.value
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
        login = (args.host, host_key, args.user) if kind == 1 else None
        console = Console(sock, pty, login)
        request = Request(service=kind, argument=arg.encode() if arg is not None else None,
                          terminal=(os.environ.get("TERM") or "xterm").encode() if pty else None,
                          columns=console.size[0], rows=console.size[1])
        drive(args.library, args.user, host_key, key, [request], sock.recv, sock.sendall, console.event,
              banner=ServerBanner(pty or os.name == "nt").show)
        return console.status


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, RuntimeError, EOFError) as error:
        sys.exit(str(error))
