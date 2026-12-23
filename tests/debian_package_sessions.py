"""Verify extracted Debian interactive-session packages on an unprivileged loopback listener."""
import argparse
import contextlib
import fcntl
import hashlib
import os
import platform
import pty
import select
import signal
import socket
import struct
import subprocess as sp
import sys
import tempfile
import termios
import time
from pathlib import Path

NAMES = {"hotstone-testserver", *(f"libsshhs-{role}{suffix}" for role in ("client", "server") for suffix in ("", "1", "-dev"))}


def extract(packages, root, version):
    seen = set()
    for package in sorted(packages.glob("*.deb")):
        name, found_version, architecture = (sp.check_output(["dpkg-deb", "-f", package, field], text=True).strip()
                                            for field in ("Package", "Version", "Architecture"))
        assert name in NAMES - seen and found_version == version, (name, found_version)
        assert architecture == ("all" if name == "hotstone-testserver" else "amd64")
        sp.run(["dpkg-deb", "-x", package, root], check=True)
        seen.add(name)
    assert seen == NAMES, seen


def terminal(command, work, env):
    master, slave = pty.openpty()
    def resize(cols, rows):
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
    with contextlib.ExitStack() as cleanup:
        cleanup.callback(os.close, master)
        cleanup.callback(os.close, slave)
        resize(80, 24)
        with sp.Popen(command, cwd=work, stdin=slave, stdout=slave, stderr=slave, env=env) as proc:
            try:
                def expect(marker, command=None):
                    output = bytearray()
                    end = time.monotonic() + 8
                    while marker not in output:
                        assert proc.poll() is None and time.monotonic() < end, (marker, bytes(output))
                        if command:
                            os.write(master, command)
                        if select.select([master], [], [], .25)[0]:
                            output.extend(os.read(master, 8192))
                expect(b"> ")
                expect(b"80x24", b"size\r")
                resize(101, 37)
                proc.send_signal(signal.SIGWINCH)
                expect(b"101x37", b"size\r")
                os.write(master, b"exit\r")
                assert proc.wait(timeout=8) == 0
            finally:
                if proc.poll() is None:
                    proc.terminate()


def run(options):
    assert os.geteuid() != 0, "Run the SSH peers as an unprivileged account"
    host = socket.gethostname().split(".")[0]
    assert not options.host or host == options.host, (host, options.host)
    debian = Path("/etc/debian_version").read_text().strip()
    assert debian.split(".")[0] == "13" and platform.machine() == "x86_64", (debian, platform.machine())
    with tempfile.TemporaryDirectory(prefix="hs-package-sessions-") as temp:
        work = Path(temp)
        root = work / "packages"
        root.mkdir()
        extract(options.packages.resolve(), root, options.version)
        libs = root / "usr/lib/x86_64-linux-gnu"
        for role in ("client", "server"):
            library = libs / f"libsshhs_{role}.so.1"
            print(f"{role} {hashlib.sha256(library.read_bytes()).hexdigest()}", flush=True)
        for name in ("host", "user"):
            sp.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", work / name], check=True)
        (work / "known_hosts").write_text("hs-debian " + (work / "host.pub").read_text())
        env = dict(os.environ, HOME=str(work), TERM="xterm", PYTHONDONTWRITEBYTECODE="1")
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = str(reserve.getsockname()[1])
        sdk_client = root / "usr/share/doc/libsshhs-client-dev/examples/hotstone-session.py"
        clients = [
            [sys.executable, "-B", str(sdk_client), "--library", str(libs / "libsshhs_client.so.1"), "--pty",
             "--user", "hotstone", "--identity", "user", "--host-key", "host.pub", "--port", port, "127.0.0.1"],
            ["ssh", "-F", "none", "-tt", "-e", "none", "-p", port, "-i", "user", "-o", "BatchMode=yes",
             "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "StrictHostKeyChecking=yes",
             "-o", "HostKeyAlias=hs-debian", "-o", "UserKnownHostsFile=known_hosts", "-o", "GlobalKnownHostsFile=none",
             "hotstone@127.0.0.1"],
        ]
        no_term = {name: value for name, value in env.items() if name != "TERM"}
        for client, peer_env in ((clients[0], env), (clients[1], env), (clients[1], no_term)):
            with sp.Popen([sys.executable, "-B", root / "usr/bin/hotstone-testserver", "--interactive", "--library",
                           libs / "libsshhs_server.so.1", "--host-key", "host", "--public-key", "user.pub",
                           "--listen", "127.0.0.1", "--port", port], cwd=work, env=env,
                          stdout=sp.PIPE, stderr=sp.STDOUT) as server:
                try:
                    assert server.stdout.readline().startswith(b"Host key SHA256:")
                    assert server.stdout.readline().startswith(b"Listening on 127.0.0.1")
                    terminal(client, work, peer_env)
                    assert server.wait(timeout=8) == 0
                finally:
                    if server.poll() is None:
                        server.terminate()
        print(f"Debian {debian} amd64 ({host}), {options.version}, seven packages: SDK client and OpenSSH "
              "(with and without TERM) each passed shell input, resize 80x24 -> 101x37 and exit 0 on loopback.", flush=True)


if __name__ == "__main__":
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("packages", type=Path)
    args.add_argument("--version", required=True)
    args.add_argument("--host", help="expected short hostname")
    run(args.parse_args())
