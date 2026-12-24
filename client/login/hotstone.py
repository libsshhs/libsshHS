#!/usr/bin/python3
"""Use a pinned libsshHS connection for a login shell, commands and SFTP."""
import argparse
import contextlib
import getpass
import json
import os
import re
import socket
import sys
import sysconfig
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from file_transfer import Transfer, download, field, listing, request, upload
from hotstone_console import Console, ServerBanner, raw_terminal
from login_keys import create_file, fingerprint, generate, public_file

if not (HERE / "libsshhs.py").exists():
    sys.path.insert(0, str(HERE.parents[1] / "bindings/python"))
from libsshhs import Library, Request


def profile_path(name):
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}", name):
        raise ValueError("Use letters, digits, dots, underscores or hyphens in the profile name")
    if os.name == "nt":
        base = Path(os.environ["LOCALAPPDATA"])
    else:
        base = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
    return base / "hotstone" / (name + ".json")


def save_profile(args):
    key = public_file(args.host_key)
    if fingerprint(key) != args.fingerprint:
        raise ValueError("The host public key does not match the independently verified fingerprint")
    if not 1 <= args.port <= 65535:
        raise ValueError("Invalid port")
    path = profile_path(args.name)
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    config = {"host": args.host, "port": args.port, "user": args.user,
              "identity": str(args.identity.resolve(strict=True)),
              "host_public": key.public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw).hex()}
    encoded = (json.dumps(config, indent=2) + "\n").encode()
    if args.update:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
            tmp = Path(stream.name)
            stream.write(encoded)
        try:
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)
    else:
        create_file(path, encoded)
    print(f"Saved {args.name} for {args.user}@{args.host}:{args.port} with host key {fingerprint(key)}")


def identity(path):
    data = path.read_bytes()
    try:
        key = ser.load_ssh_private_key(data, password=None)
    except (TypeError, ValueError) as error:
        if "password" not in str(error).lower() and "encrypted" not in str(error).lower():
            raise
        key = ser.load_ssh_private_key(data, password=getpass.getpass("Identity passphrase: ").encode())
    if not isinstance(key, Ed25519PrivateKey):
        raise TypeError("Use an Ed25519 private identity")
    return key


def library_path():
    if os.name == "nt":
        return HERE / "bin" / "sshhs_client.dll"
    return Path("/usr/lib") / sysconfig.get_config_var("MULTIARCH") / "libsshhs_client.so.1"


def run(args):
    config = json.loads(profile_path(args.name).read_text(encoding="utf-8"))
    key = identity(Path(config["identity"]))
    host = bytes.fromhex(config["host_public"])
    user = config["user"]
    library = Library("client", args.library or library_path())
    public = key.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)
    with socket.create_connection((config["host"], config["port"]), timeout=15) as sock:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        # Bound authentication I/O. An authenticated shell may legitimately stay idle.
        def drive(requests, handler, raw=False):
            def event(kind, ident, data):
                sock.settimeout(None)
                return handler(kind, ident, data)
            # Like OpenSSH, show the server's authentication banner on stderr.
            banner = ServerBanner(raw or os.name == "nt")
            library.run(user, host, public, sock.recv, sock.sendall, key.sign, event,
                        requests=requests or (), sftp=requests is None, banner=banner.show)

        if args.action in ("shell", "exec"):
            pty = args.pty
            if pty is None:
                pty = args.action == "shell" and sys.stdin.isatty() and sys.stdout.isatty()
            login = (config["host"], host, user) if args.action == "shell" else None
            console = Console(sock, pty, login)
            command = getattr(args, "command", None)
            channel = Request(service=1 if command is None else 2,
                                          argument=command.encode() if command is not None else None,
                                          terminal=(os.environ.get("TERM") or "xterm-256color").encode() if pty else None,
                                          columns=console.size[0], rows=console.size[1])
            with raw_terminal(pty):
                drive([channel], console.event, pty)
            return console.status
        if args.action == "get":
            ops = download(args.remote, args.local)
        elif args.action == "put":
            ops = upload(args.local, args.remote, args.replace)
        elif args.action == "ls":
            ops = listing(args.remote)
        elif args.action == "mv":
            ops = request(18, field(args.remote.encode()) + field(args.destination.encode()))
        elif args.action == "mkdir":
            ops = request(14, field(args.remote.encode()) + bytes(4))
        else:
            ops = request(13 if args.action == "rm" else 15, field(args.remote.encode()))
        with contextlib.closing(ops):
            transfer = Transfer(ops)
            drive(None, transfer.event)
            if transfer.current is not None:
                raise EOFError("SFTP session ended before the operation completed")
    return 0


def main():
    parser = argparse.ArgumentParser(prog="hotstone", description=__doc__)
    parser.add_argument("--library", type=Path, help="override the installed libsshHS client library")
    choices = parser.add_subparsers(dest="action", required=True)
    keygen = choices.add_parser("keygen", help="generate a local Ed25519 identity")
    keygen.add_argument("file", type=Path)
    keygen.add_argument("--no-passphrase", action="store_true")
    show = choices.add_parser("fingerprint", help="show a public key fingerprint")
    show.add_argument("file", type=Path)
    profile = choices.add_parser("profile", help="save a host and verified host key")
    profile.add_argument("name")
    profile.add_argument("--host", required=True)
    profile.add_argument("--port", type=int, default=2223)
    profile.add_argument("--user", required=True)
    profile.add_argument("--identity", type=Path, required=True)
    profile.add_argument("--host-key", type=Path, required=True)
    profile.add_argument("--fingerprint", required=True)
    profile.add_argument("--update", action="store_true", help="replace an existing profile")
    for action, description in (("shell", "open a login shell"), ("exec", "run a shell command"),
                                ("get", "download a file"), ("put", "upload a file"), ("ls", "list a directory"),
                                ("mkdir", "create a remote directory"), ("mv", "rename a remote entry"),
                                ("rm", "remove a remote file"), ("rmdir", "remove an empty remote directory")):
        cmd = choices.add_parser(action, help=description)
        cmd.add_argument("name", help="connection profile")
        if action in ("shell", "exec"):
            cmd.add_argument("--pty", action=argparse.BooleanOptionalAction, default=None)
        if action == "exec":
            cmd.add_argument("command", help="one command string for the remote shell")
        if action == "put":
            cmd.add_argument("local", type=Path)
            cmd.add_argument("--replace", action="store_true", help="atomically replace an existing remote file")
        if action not in ("shell", "exec"):
            if action == "ls":
                cmd.add_argument("remote", nargs="?", default=".")
            else:
                cmd.add_argument("remote")
        if action == "get":
            cmd.add_argument("local", type=Path)
        if action == "mv":
            cmd.add_argument("destination")
    args = parser.parse_args()
    if args.action == "keygen":
        passphrase = None
        if not args.no_passphrase:
            passphrase = getpass.getpass("New identity passphrase: ").encode()
            if not passphrase or passphrase != getpass.getpass("Confirm passphrase: ").encode():
                parser.error("Enter the same nonempty passphrase twice")
        print(fingerprint(generate(args.file, passphrase)))
    elif args.action == "fingerprint":
        print(fingerprint(public_file(args.file)))
    elif args.action == "profile":
        save_profile(args)
    else:
        return run(args)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, EOFError, ValueError, TypeError, RuntimeError) as error:
        print(f"hotstone: {error}", file=sys.stderr)
        sys.exit(255)
