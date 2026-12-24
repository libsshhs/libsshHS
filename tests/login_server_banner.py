"""Check that the CLI and SDK example show an OpenSSH Banner safely (LOGIN-13, Linux).

A private, unprivileged sshd serves each loopback connection in inetd mode (-i).
Its Banner file contains terminal controls, which the clients must neutralize.
"""
import argparse
import getpass
import json
import os
from pathlib import Path
import shlex
import socket
import subprocess as sp
import sys
import tempfile
import threading

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
BANNER = ("Authorized use only\n"
          "\x1b]0;owned\x07Ünïcødé \x1b[31mred\x1b[0m\r\n"
          "tab\there, bidi‮end, C1\u009bdone\n").encode()
SHOWN = ("Authorized use only\n"
         "�]0;owned�Ünïcødé �[31mred�[0m\n"
         "tab\there, bidi�end, C1�done\n").encode()


def write_key(path, key):
    path.write_bytes(key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.OpenSSH, ser.NoEncryption()))
    path.chmod(0o600)


def raw_public(key):
    return key.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw).hex()


def serve(sock, sshd, cfg, log):
    while True:
        try:
            conn, _ = sock.accept()
        except OSError:
            return
        with conn:
            sp.run([sshd, "-i", "-e", "-f", str(cfg)], stdin=conn.fileno(), stdout=conn.fileno(),
                   stderr=log, timeout=30, check=False)


def check(base, library, sshd):
    host, user, other = (Ed25519PrivateKey.generate() for _ in range(3))
    write_key(base / "host", host)
    write_key(base / "identity", user)
    write_key(base / "other", other)
    (base / "authorized_keys").write_bytes(
        user.public_key().public_bytes(ser.Encoding.OpenSSH, ser.PublicFormat.OpenSSH) + b"\n")
    (base / "authorized_keys").chmod(0o600)
    (base / "banner").write_bytes(BANNER)
    cfg = base / "sshd_config"
    cfg.write_text("\n".join([
        f"HostKey {base / 'host'}", f"AuthorizedKeysFile {base / 'authorized_keys'}",
        f"AllowUsers {getpass.getuser()}", "AuthenticationMethods publickey", "PasswordAuthentication no",
        "KbdInteractiveAuthentication no", "PermitUserRC no", "DisableForwarding yes", "PrintMotd no",
        "PrintLastLog no", "HostKeyAlgorithms ssh-ed25519", "PubkeyAcceptedAlgorithms ssh-ed25519",
        f"Banner {base / 'banner'}", "LogLevel VERBOSE"]) + "\n")
    env = {**os.environ, "XDG_CONFIG_HOME": str(base / "config")}
    profile = base / "config/hotstone/server-banner.json"
    profile.parent.mkdir(parents=True)
    with socket.socket() as sock, open(base / "sshd.log", "wb") as log:
        sock.bind(("127.0.0.1", 0))
        sock.listen()
        port = sock.getsockname()[1]
        threading.Thread(target=serve, args=(sock, sshd, cfg, log), daemon=True).start()

        def save(identity):
            profile.write_text(json.dumps(dict(host="127.0.0.1", port=port, user=getpass.getuser(),
                                               identity=str(base / identity), host_public=raw_public(host))))

        cli = [sys.executable, "-B", str(ROOT / "client/login/hotstone.py"), "--library", str(library)]
        save("identity")
        proc = sp.run([*cli, "exec", "server-banner", "printf clean"], capture_output=True, env=env, timeout=20)
        assert (proc.returncode, proc.stdout, proc.stderr) == (0, b"clean", SHOWN), proc
        print("LOGIN-13a PASS CLI exec: filtered banner on stderr, clean stdout")

        example = [sys.executable, "-B", str(ROOT / "client/examples/hotstone-session.py"), "--library",
                   str(library), "--identity", str(base / "identity"), "--host-key", str(base / "host.pub"),
                   "--user", getpass.getuser(), "--port", str(port), "--exec", "printf clean", "127.0.0.1"]
        (base / "host.pub").write_bytes(
            host.public_key().public_bytes(ser.Encoding.OpenSSH, ser.PublicFormat.OpenSSH) + b"\n")
        proc = sp.run(example, capture_output=True, env=env, timeout=20)
        assert (proc.returncode, proc.stdout, proc.stderr) == (0, b"clean", SHOWN), proc
        print("LOGIN-13b PASS SDK example exec: filtered banner on stderr, clean stdout")

        child = shlex.join([*cli, "shell", "server-banner"])
        proc = sp.run(["script", "--quiet", "--return", "--echo=never", "--command", child, os.devnull],
                      input=b"exit 23\n", capture_output=True, timeout=20, env=env)
        output = proc.stdout
        assert proc.returncode == 23, (proc.returncode, output, proc.stderr)
        shown_raw = SHOWN.replace(b"\n", b"\r\n")
        assert output.count(shown_raw) == 1, output
        assert b"\x1b]0;owned" not in output and b"\x1b[31mred" not in output, output
        assert output.index(shown_raw) < output.index(b"AUTHENTICATION SUCCESSFUL"), output
        print("LOGIN-13c PASS CLI shell in a PTY: banner once, CRLF, before the success banner")

        save("other")
        proc = sp.run([*cli, "exec", "server-banner", "printf clean"], capture_output=True, env=env, timeout=20)
        assert proc.returncode == 255 and proc.stdout == b"", proc
        assert proc.stderr.startswith(SHOWN) and b"authentication refused" in proc.stderr, proc
        print("LOGIN-13d PASS refused identity: banner shown before the refusal message")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--library", type=Path, required=True, help="libsshhs_client.so to test")
    parser.add_argument("--sshd", default="/usr/sbin/sshd")
    args = parser.parse_args()
    # OpenSSH StrictModes checks every parent directory up to the home directory.
    with tempfile.TemporaryDirectory(prefix=".hotstone-banner-", dir=Path.home()) as directory:
        check(Path(directory), args.library.resolve(strict=True), args.sshd)
