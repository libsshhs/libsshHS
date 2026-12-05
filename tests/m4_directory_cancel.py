"""P54: cancel a real OpenSSH directory listing while a shell uses the same SSH transport."""
import argparse
import getpass
import os
import runpy
import shlex
import struct
import subprocess as sp
import sys
import tempfile
import time
from pathlib import Path

from m4_parallel_exec import ROOT, child, sdk, winpath

DEPTH = 4
MARKER = b"HS-directory-shell-alive"


def packet(stream):
    length = stream.read(4)
    if not length:
        return b""
    size = int.from_bytes(length, "big")
    assert len(length) == 4 and 5 <= size <= 256 * 1024
    body = stream.read(size)
    assert len(body) == size
    return length + body


def delayed(work):
    """Keep three genuine OpenSSH READDIR replies until the client sees the shell reply."""
    incoming, outgoing = sys.stdin.buffer, sys.stdout.buffer
    held, reads, closes = [], 0, 0
    with child(["/usr/lib/openssh/sftp-server", "-d", str(work)], stdin=sp.PIPE, stdout=sp.PIPE) as backend:
        while request := packet(incoming):
            backend.stdin.write(request)
            backend.stdin.flush()
            reply = packet(backend.stdout)
            assert reply
            if request[4] == 12 and not closes:
                reads += 1
                assert reads <= DEPTH, "READDIR issued after cancellation"
                held.append(reply)
                if reads < DEPTH:
                    continue
                assert held[0][4] == 104
                outgoing.write(held.pop(0))
                outgoing.flush()
                deadline = time.monotonic() + 10
                while not (work / "shell-received").exists():
                    if time.monotonic() > deadline:
                        raise TimeoutError("Shell did not respond with three READDIR replies outstanding")
                    time.sleep(.01)
                for response in reversed(held):
                    outgoing.write(response)
                held.clear()
            else:
                if request[4] == 4:
                    assert reply[4] == 101 and reply[9:13] == bytes(4)
                    closes += 1
                outgoing.write(reply)
            outgoing.flush()
    assert (reads, closes) == (DEPTH, 2), (reads, closes)
    (work / "peer-finished").write_text(f"{reads} {closes}")


def worker(work, account, mode, library=None, example=None):
    windows = os.name == "nt"
    if windows:
        sys.path.insert(0, str(ROOT / "build/m3/python"))
    from cryptography.hazmat.primitives import serialization
    if library is None or example is None:
        directory = sdk("client", windows)
        library = directory / ("bin/sshhs_client.dll" if windows else "lib/libsshhs_client.so")
        example = directory / "beispiel/hotstone-session.py"
    app = runpy.run_path(str(example))
    host = app["api"]["read_public"](work / "host.pub", b"ssh-ed25519")[1]
    key = serialization.load_ssh_private_key((work / "user").read_bytes(), password=None)
    requests = [app["DirectoryChannel"](DEPTH), app["Request"](service=1)]
    ready = cancel = ping = received = shutdown_sftp = shutdown_shell = False
    stdout = bytearray()
    started, batches = 0, 0
    finished, closed = [], {}
    found = False
    cancel_ns = finished_ns = None

    def handle(kind, ident, data):
        nonlocal ready, cancel, ping, received, shutdown_sftp, shutdown_shell, started, batches, found
        nonlocal cancel_ns, finished_ns
        if kind == 45:
            assert ident == 0 and not ready
            ready = True
        elif kind == 46:
            assert ident == 0 and data[0] == 104 and not (cancel and started == 1)
            if started == 1:
                batches += 1
                if mode == "delayed":
                    cancel = True
                    cancel_ns = time.perf_counter_ns()
                    return b"\x01"
            elif started == 2:
                found |= b"second-list-marker" in data
        elif kind == 47:
            if started == 1:
                finished_ns = time.perf_counter_ns()
            assert ident == 0 and len(finished) + 1 == started
            finished.append(struct.unpack(">II", data))
            if mode == "delayed" and len(finished) == 1:
                assert received
        elif kind in (15, 16):
            if kind == 15:
                assert ident == 1
                stdout.extend(data)
                if MARKER in stdout and not received:
                    received = True
                    if mode == "delayed":
                        assert not finished and cancel
                        (work / "shell-received").touch()
            return struct.pack(">I", len(data)) if data else b""
        elif kind == 17:
            assert ident not in closed
            closed[ident] = data
        elif kind == 38:
            active = {i: cap for i, cap, _ in struct.iter_unpack(">III", data)}
            if batches and not cancel:
                cancel = True
                cancel_ns = time.perf_counter_ns()
                return struct.pack(">BI", 8, 0)
            if cancel and not ping and active.get(1):
                ping = True
                return struct.pack(">BI", 2, 1) + b"printf 'HS-directory-shell-alive\\n'\n"
            if ready and started == len(finished) and started < 3 and (not started or received):
                path = (b"large", b"small", b"missing")[started]
                started += 1
                return struct.pack(">BI", 7, 0) + path
            if len(finished) == 3 and not shutdown_sftp:
                shutdown_sftp = True
                return struct.pack(">BI", 3, 0)
            if shutdown_sftp and not shutdown_shell and active.get(1):
                shutdown_shell = True
                return struct.pack(">BI", 2, 1) + b"exit 0\n"
            return b"\x01"
        return b""

    def write(data):
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()

    # A NAME frame from OpenSSH exceeds this channel's SSH receive window.
    app["drive"](library, account, host, key, requests, lambda n: os.read(sys.stdin.fileno(), n), write, handle, 1024)
    assert batches and found and received and finished == [(1, 0), (0, 0), (2, 2)], (batches, found, finished)
    assert closed == {0: bytes(4), 1: bytes(4)}, closed
    assert cancel_ns is not None and finished_ns is not None and finished_ns >= cancel_ns
    return finished_ns - cancel_ns


def run(windows):
    with tempfile.TemporaryDirectory(prefix=".hs-p54-", dir=Path.home()) as tmp:
        work = Path(tmp)
        for name in ("host", "user"):
            sp.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", work / name], check=True, timeout=8)
        (work / "large").mkdir()
        (work / "small").mkdir()
        (work / "small/second-list-marker").touch()
        for i in range(1536):
            (work / "large" / f"entry-{i:04}").touch()
        path = winpath if windows else str
        script = Path(__file__).resolve()
        for mode in ("openssh", "delayed"):
            subsystem = (f"internal-sftp -d {work}" if mode == "openssh" else
                         shlex.join([sys.executable, "-B", str(script), "--delay", str(work)]))
            account = getpass.getuser()
            conf = work / "sshd_config"
            conf.write_text(f"HostKey {work}/host\nAuthorizedKeysFile {work}/user.pub\nAllowUsers {account}\n"
                            "AuthenticationMethods publickey\nPermitRootLogin no\nPermitUserRC no\nDisableForwarding yes\n"
                            f"PrintMotd no\nLogLevel VERBOSE\nSubsystem sftp {subsystem}\n")
            with (work / "sshd.log").open("wb") as log, child(
                ["/usr/sbin/sshd", "-i", "-e", "-f", str(conf)], stdin=sp.PIPE, stdout=sp.PIPE, stderr=log,
            ) as daemon:
                cmd = ["python.exe" if windows else sys.executable, "-B", path(script), "--worker", path(work), account, mode]
                result = sp.run(cmd, stdin=daemon.stdout, stdout=daemon.stdin, stderr=sp.PIPE, timeout=30, check=False)
                assert result.returncode == 0, (result.stderr, (work / "sshd.log").read_text())
            assert (work / "sshd.log").read_text().count("Accepted publickey for ") == 1
        assert (work / "peer-finished").read_text() == "4 2"
        print(f"P54 {'Windows' if windows else 'Linux'}: 1536-file listing cancelled, one SSH login per run, "
              "shell answered with three OpenSSH READDIR replies outstanding, no extra read, one cancellation, "
              "CLOSE confirmed, second listing completed and missing directory reported.")


if __name__ == "__main__":
    if sys.argv[1:2] == ["--delay"]:
        delayed(Path(sys.argv[2]))
    elif sys.argv[1:2] == ["--worker"]:
        worker(Path(sys.argv[2]), sys.argv[3], sys.argv[4])
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--windows", action="store_true")
        run(parser.parse_args().windows)
