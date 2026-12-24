"""Verify the HotStone login from Window B using the Windows libsshHS client."""
import argparse
import base64
from pathlib import Path
import re
import socket
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
if not (HERE / "libsshhs.py").is_file():
    sys.path.insert(0, str(HERE.parents[1] / "bindings/python"))

from hotstone_console import Console, raw_terminal
from libsshhs import Library, Request
import security_key as sk


class AccountCheck:
    """One bounded, non-interactive id probe. Never render remote text as prompts."""
    def __init__(self):
        self.output = bytearray()
        self.status = None
        self.eof = False

    def event(self, kind, ident, data):
        if kind == 38:
            if self.eof:
                return b"\x01"
            self.eof = True
            return b"\x03" + data[:4]
        if kind == 15:
            if len(data) + len(self.output) > 256:
                raise ValueError("Unexpected account output")
            self.output.extend(data)
            return struct.pack(">I", len(data)) if data else b""
        if kind == 16 and data:
            raise RuntimeError("The server reported an error while checking the account")
        if kind == 17 and len(data) == 4:
            self.status = int.from_bytes(data, "big")
        if kind == 40:
            raise RuntimeError("The server refused the account check")
        return b""

    def verify(self, user):
        if self.status != 0 or self.output != user.encode("ascii") + b"\n":
            raise RuntimeError("The remote account or command status did not match Step 7")


def connect(library, server, port, user, host, public, key, shell=False):
    with socket.create_connection((server, port), timeout=15) as sock:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        if shell:
            if not sys.stdin.isatty() or not sys.stdout.isatty():
                raise RuntimeError("Open the shell from an interactive PC terminal")
            receiver = Console(sock, True)
            request = Request(service=1, terminal=b"xterm-256color",
                              columns=receiver.size[0], rows=receiver.size[1])
        else:
            receiver = AccountCheck()
            request = Request(service=2, argument=b"id -un")

        def event(kind, ident, data):
            if shell and kind == 39:
                sock.settimeout(None)
            return receiver.event(kind, ident, data)

        def sign(message):
            print("3. [B | PC] Host key verified. Use the Windows security prompt for the PIN.\r\n"
                  "   Touch your USB key when it flashes. Wait for the result.", flush=True)
            return sk.sign(key, message)

        with raw_terminal(shell):
            library.run(user, host, public, sock.recv, sock.sendall, sign, event,
                        requests=[request], security_key_application=sk.APPLICATION)
        return receiver


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--user", required=True)
    parser.add_argument("--host-blob", required=True)
    parser.add_argument("--host-pin", required=True)
    parser.add_argument("--login-pin", required=True)
    parser.add_argument("--identity", type=Path, required=True)
    parser.add_argument("--shell", action="store_true")
    args = parser.parse_args()
    if (not re.fullmatch(r"[a-zA-Z0-9.:-]{1,253}", args.server) or not 1 <= args.port <= 65535
            or not re.fullmatch(r"[a-zA-Z_][a-zA-Z_0-9.-]*\$?", args.user)):
        raise ValueError("Invalid address, port or login name")
    host = sk.checked_public(base64.b64decode(args.host_blob, validate=True), args.host_pin, b"ssh-ed25519")
    library = Library("client", HERE / "bin" / "sshhs_client.dll")
    sk.windows_helper()
    print("2. [B | PC] Unlock your Step 4 file. Keep Window A open.")
    public, key = sk.unlock(args.identity, args.login_pin)
    receiver = connect(library, args.server, args.port, args.user, host, public, key, args.shell)
    if args.shell:
        return receiver.status
    receiver.verify(args.user)
    print(f"4. [OK] libsshHS FIDO2 login verified. id -un returned {args.user}.")
    print("   [B | PC] You are back in PowerShell. No service settings changed.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n[STOP] Cancelled. Keep Window A open.", file=sys.stderr)
        sys.exit(130)
    except (OSError, EOFError, ValueError, RuntimeError) as error:
        print(f"[STOP] {error}. Keep Window A open.", file=sys.stderr)
        sys.exit(1)
