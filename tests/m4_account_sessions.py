"""P21: two separately authenticated SSH accounts on one native server listener."""
import argparse
import os
import select
import shlex
import shutil
import subprocess as sp
import sys
import tempfile
import time
from pathlib import Path

from m3_host_identity import listening
from m4_parallel_exec import ROOT, child, host_identity, sdk, winpath


def receive(proc, marker):
    seen = bytearray()
    deadline = time.monotonic() + 6
    while marker not in seen:
        remaining = deadline - time.monotonic()
        assert remaining > 0 and select.select([proc.stdout], [], [], remaining)[0], (marker, bytes(seen))
        data = os.read(proc.stdout.fileno(), 8192)
        assert data, (marker, bytes(seen), proc.poll())
        seen.extend(data)
    return bytes(seen)


def send(proc, data):
    proc.stdin.write(data)
    proc.stdin.flush()


def exercise(work, base, daemon):
    alice = [*base, "-i", str(work / "terminal"), "hotstone@127.0.0.1"]
    bob = [*base, "-i", str(work / "echo")]
    target = "archive@127.0.0.1"
    control = work / "control"
    with child([*bob, "-MN", "-S", str(control), target], stderr=sp.PIPE) as master:
        deadline = time.monotonic() + 8
        while not control.is_socket():
            assert master.poll() is None and time.monotonic() < deadline
            time.sleep(.025)
        shared = ["ssh", "-F", "none", "-S", str(control), "-o", "ProxyCommand=false"]
        denied = sp.run([*bob, "-T", target], input=b"exit\n", capture_output=True, timeout=6, check=False)
        assert denied.returncode != 0 and b"shell request failed" in denied.stderr, denied
        crossed = sp.run([*bob, "hotstone@127.0.0.1", "hotstone-test"], capture_output=True, timeout=6, check=False)
        assert crossed.returncode == 255 and b"Permission denied" in crossed.stderr, crossed
        with child([*shared, "-T", "-s", target, "hotstone-echo"], stdin=sp.PIPE, stdout=sp.PIPE) as echo:
            with child(alice, stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.PIPE) as terminal:
                receive(terminal, b"> ")
                send(terminal, b"he")
                marker = b"\x00archive-1\xff"
                send(echo, marker)
                assert receive(echo, marker) == marker
                send(terminal, b"lp\n")
                receive(terminal, b"help, size, exit\r\n")
                send(terminal, b"exit\n")
                assert terminal.wait(timeout=6) == 0
            marker = b"\x00archive-after-disconnect\xff"
            send(echo, marker)
            assert receive(echo, marker) == marker
            assert daemon.poll() is None and master.poll() is None
            fresh = sp.run([*alice, "hotstone-test"], capture_output=True, timeout=8, check=False)
            assert (fresh.returncode, fresh.stdout) == (0, b"HotStone SSH test OK\r\n"), fresh
            assert daemon.wait(timeout=8) == 0
            assert echo.wait(timeout=6) != 0, "unfinished echo reported success at shutdown"
            assert echo.stdout.read(1) == b""
            master.wait(timeout=6)


def run(windows):
    if windows:
        os.environ["PYTHONPATH"] = str(ROOT / "build/m3/python")
        os.environ["WSLENV"] = "PYTHONPATH/p:" + os.environ.get("WSLENV", "")
    path = winpath if windows else str
    python = "python.exe" if windows else sys.executable
    directory = sdk("server", windows)
    example = directory / ("bin" if windows else "examples") / "hotstone-testserver.py"
    library = directory / ("bin/sshhs_server.dll" if windows else "lib/libsshhs_server.so")
    with tempfile.TemporaryDirectory(prefix=".hs-p21-", dir=Path.home()) as tmp:
        work = Path(tmp)
        for name in ("host", "terminal", "echo"):
            sp.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", work / name], check=True, timeout=10)
        (work / "known_hosts").write_text("hs-p21 " + (work / "host.pub").read_text())
        port = sp.check_output([python, "-c", "import socket; s=socket.socket(); s.bind(('127.0.0.1',0)); print(s.getsockname()[1])"], text=True).strip()
        base = ["ssh", "-F", "none", "-T", "-e", "none", "-p", port, "-o", "IdentitiesOnly=yes",
                "-o", "IdentityAgent=none", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
                "-o", "HostKeyAlias=hs-p21", "-o", "GlobalKnownHostsFile=none",
                "-o", f"UserKnownHostsFile={work / 'known_hosts'}"]
        if windows:
            plink = shutil.which("plink.exe") or "/mnt/c/Program Files/PuTTY/plink.exe"
            base += ["-o", "ProxyCommand=" + shlex.quote(plink) + " -batch -raw -P %p 127.0.0.1"]
        with host_identity(work, windows) as host:
            cmd = [python, "-B", path(example), "--library", path(library), "--interactive", "--host-key",
                   path(host), "--public-key", path(work / "terminal.pub"), "--port", port, "--session-account",
                   "archive", path(work / "echo.pub"), "echo", "--completed-connections", "2"]
            with listening(cmd, work) as (daemon, _):
                exercise(work, base, daemon)
        print(f"P21 {'Windows' if windows else 'Linux'}: two SSH accounts on one listener, key/name and service "
              "binding, independent terminal and binary echo, surviving connection, new login and controlled shutdown passed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--windows", action="store_true")
    run(parser.parse_args().windows)
