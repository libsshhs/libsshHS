"""P10: verify restart and host-key rotation with strict OpenSSH host checking."""

import argparse
import os
import queue
import socket
import subprocess as sp
import sys
import tempfile
import threading
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DRIVER = ROOT / "server/examples/hotstone-testserver.py"


@contextmanager
def listening(command, work, passphrase=None, transcript=None):
    child = sp.Popen(command, cwd=work, stdin=sp.PIPE if passphrase else sp.DEVNULL,
                     stdout=sp.PIPE, stderr=sp.STDOUT, text=True)
    lines = queue.Queue()

    def collect():
        for line in child.stdout:
            if transcript is not None:
                transcript.append(line.strip())
            lines.put(line.strip())
        lines.put(None)

    reader = threading.Thread(target=collect, daemon=True)
    reader.start()
    try:
        if passphrase:
            child.stdin.write(passphrase + "\n")
            child.stdin.close()
        announcement = lines.get(timeout=10)
        if not announcement or not announcement.startswith("Host key SHA256:"):
            raise RuntimeError(f"Server startup failed: {announcement}")
        if not (lines.get(timeout=5) or "").startswith("Listening on "):
            raise RuntimeError("Missing listener announcement")
        yield child, announcement.split()[-1]
    except Exception as exc:
        while not lines.empty():
            message = lines.get_nowait()
            if message:
                exc.add_note(message)
        raise
    finally:
        if child.poll() is None:
            child.terminate()
        child.wait(timeout=5)
        reader.join(timeout=3)
        child.stdout.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--driver", type=Path, default=DRIVER)
    parser.add_argument("--library", type=Path)
    parser.add_argument("--encrypted", action="store_true", help="also test the 0.4.0 passphrase option")
    opt = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="hotstone-p10-") as tmp:
        work = Path(tmp)
        for name in ("user", "original", "replacement", "encrypted"):
            password = "fixture" if name == "encrypted" else ""
            sp.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", password, "-f", name],
                   cwd=work, check=True, timeout=15)
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = str(reserve.getsockname()[1])
        server = [sys.executable, str(opt.driver.resolve()), "--port", port, "--public-key", "user.pub"]
        if opt.library:
            server.extend(["--library", str(opt.library.resolve())])
        client = [
            "ssh", "-F", "none", "-nT", "-p", port, "-i", "user",
            "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
            "-o", "StrictHostKeyChecking=yes", "-o", "HostKeyAlias=hotstone-p10",
            "-o", "UserKnownHostsFile=known_hosts", "-o", "GlobalKnownHostsFile=none",
            "-o", "UpdateHostKeys=no", "-o", "KexAlgorithms=curve25519-sha256",
            "hotstone@127.0.0.1", "hotstone-test",
        ]

        def trust(name):
            public = (work / (name + ".pub")).read_text().split()
            (work / "known_hosts").write_text("hotstone-p10 " + " ".join(public[:2]) + "\n")
            return sp.check_output(["ssh-keygen", "-lf", name + ".pub"], cwd=work, text=True).split()[1]

        def connect(child):
            result = sp.run(client, check=False, cwd=work, capture_output=True, timeout=15)
            assert result.returncode == 0 and result.stdout.strip() == b"HotStone SSH test OK", result
            assert child.wait(timeout=5) == 0

        original = trust("original")
        for _ in range(2):
            with listening([*server, "--host-key", "original"], work) as (child, fp):
                assert fp == original
                connect(child)
        print("P10: same host key accepted after restart")
        with listening([*server, "--host-key", "replacement"], work) as (child, fp):
            rejected = sp.run(client, check=False, cwd=work, capture_output=True, timeout=15)
            assert rejected.returncode == 255 and b"HOST IDENTIFICATION HAS CHANGED" in rejected.stderr, rejected
            assert not rejected.stdout and fp != original
            assert trust("replacement") == fp
            connect(child)
        print("P10: changed host key rejected; explicit trust update accepted")

        with listening(server, work) as (_, first):
            pass
        with listening(server, work) as (_, second):
            assert first != second
        print("P10: default still generates fresh host keys")
        if opt.encrypted:
            encrypted = trust("encrypted")
            command = [*server, "--host-key", "encrypted", "--ask-passphrase"]
            rejected = sp.run(command, check=False, cwd=work, input="incorrect\n", capture_output=True,
                              text=True, timeout=8)
            assert rejected.returncode and not rejected.stdout and "Could not unlock" in rejected.stderr
            with listening(command, work, "fixture") as (child, fp):
                assert fp == encrypted
                connect(child)
            print("P45: encrypted host key signed the OpenSSH handshake; wrong passphrase rejected")
        (work / "oversize").write_bytes(b"x" * 16385)
        (work / "oversize").chmod(0o600)
        if os.name == "nt":  # Like a key from ssh-keygen: no access rules inherited from the folder.
            sid = sp.check_output(["powershell.exe", "-NoProfile", "-Command",
                                   "[Security.Principal.WindowsIdentity]::GetCurrent().User.Value"], text=True).strip()
            sp.run(["icacls", "oversize", "/inheritance:r", "/grant:r", f"*{sid}:F"],
                   cwd=work, check=True, stdout=sp.DEVNULL)
        cases = {"absent": None, "encrypted": "unencrypted", "oversize": "16 KiB"}
        if os.name == "posix":
            (work / "replacement").chmod(0o644)
            cases["replacement"] = "private to its owner"
        for name, message in cases.items():
            result = sp.run([*server, "--host-key", name], check=False, cwd=work, capture_output=True,
                            timeout=5, text=True)
            assert result.returncode != 0 and not result.stdout and "Traceback" not in result.stderr, result
            if message:
                assert message in result.stderr, result
        print("P10: invalid host key configuration rejected before listening")


if __name__ == "__main__":
    main()
