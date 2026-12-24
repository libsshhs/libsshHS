"""Single-use test peer. Only an unprivileged user on loopback can run id -un."""
import hashlib
import os
from pathlib import Path
import pwd
import socket
import subprocess as sp
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
src = ROOT / "server/setup"
sys.path.insert(0, str(src / "tools"))
sys.path.insert(0, str(src / "src/hotstone-login"))


def key_pair(provider):
    with tempfile.TemporaryDirectory() as name:
        target = Path(name) / "fixture"
        sp.run(["ssh-keygen", "-q", "-a", "4", "-N", "fixture-only", "-t", "ed25519-sk",
                "-w", provider, "-O", "application=ssh:hotstone", "-O", "verify-required",
                "-f", target], check=True, stdin=sp.DEVNULL, timeout=10)
        sys.stdout.buffer.write(target.with_suffix(".pub").read_bytes() + target.read_bytes())


def peer():
    from fido2_pc import (login_public, check_login_mode, public_line, Ed25519PrivateKey,
                          NATIVE, NATIVE_SHA, serve_connection, Settings)
    deb = src / "vendor" / NATIVE
    if hashlib.sha256(deb.read_bytes()).hexdigest() != NATIVE_SHA:
        raise ValueError("Check the native server package")
    login = login_public(sys.stdin.buffer.readline(2048))
    fido2 = sys.argv[1:] != ["--plain"]
    check_login_mode(login, fido2)
    record = pwd.getpwuid(os.getuid())
    host = Ed25519PrivateKey.generate()
    with tempfile.TemporaryDirectory() as name, socket.socket() as sock:
        temp = Path(name)
        program = temp / "account-test"
        program.write_text('#!/bin/sh\n[ "$#" = 0 ] && exec /usr/bin/id -un\n'
                           '[ "$#" = 2 ] && [ "$1" = -c ] && [ "$2" = "id -un" ] || exit 77\n'
                           'exec /usr/bin/id -un\n')
        program.chmod(0o700)
        account = pwd.struct_passwd((*record[:-2], name, str(program)))
        sp.run(["dpkg-deb", "-x", deb, temp], check=True)
        library = next(temp.glob("usr/lib/*/libsshhs_server.so.1"))
        sock.bind(("127.0.0.1", 0))
        sock.listen(1)
        sock.settimeout(20)
        port = sock.getsockname()[1]
        settings = Settings(account.pw_name, "127.0.0.1", port, temp / "unused", sftp=False,
                            banner="", require_fido2=fido2, auth_timeout=30, max_channels=1)
        print(port, account.pw_name, public_line(host.public_key()).split()[1].decode(), flush=True)
        conn, _ = sock.accept()
        sock.close()
        with conn:
            return 0 if serve_connection(conn, settings, library,
                                         test_identity=(host, login, account, temp)) else 1


if __name__ == "__main__":
    if not os.getuid():
        raise PermissionError("Use an unprivileged test account")
    if len(sys.argv) == 2 and sys.argv[1] != "--plain":
        key_pair(sys.argv[1])
    else:
        sys.exit(peer())
