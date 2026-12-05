"""TXT-PRIV-W: two native Windows processes, a private signing pipe and a pinned OpenSSH exec."""

import argparse
import ctypes as C
import os
import queue
import secrets
import socket
import subprocess as sp
import sys
import tempfile
import threading
from pathlib import Path

from m3_host_identity import listening


def check_anonymous_denial(name, private):
    import _winapi as win
    from ctypes import wintypes as W
    kernel = C.WinDLL("kernel32", use_last_error=True)
    adv = C.WinDLL("advapi32", use_last_error=True)
    kernel.GetCurrentThread.restype = W.HANDLE
    adv.ImpersonateAnonymousToken.argtypes = [W.HANDLE]
    if not adv.ImpersonateAnonymousToken(kernel.GetCurrentThread()):
        raise C.WinError(C.get_last_error())
    try:
        for path, rights in ((f"\\\\.\\pipe\\libsshHS-host-{name}", 0x00100003), (str(private), 0x80000000)):
            try:
                handle = win.CreateFile(path, rights, 0, 0, win.OPEN_EXISTING, 0, 0)
            except PermissionError:
                continue
            win.CloseHandle(handle)
            raise AssertionError("Anonymous token could open the private resource")
    finally:
        if not adv.RevertToSelf():
            raise C.WinError(C.get_last_error())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    src = Path(__file__).resolve().parents[1] / "Server Bibliothek/beispiel"
    parser.add_argument("--driver", type=Path, default=src / "hotstone-testserver.py")
    parser.add_argument("--library", type=Path, required=True)
    args = parser.parse_args()
    sid = sp.check_output(["powershell.exe", "-NoProfile", "-Command",
                           "[Security.Principal.WindowsIdentity]::GetCurrent().User.Value"], text=True).strip()
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        for key in ("host", "user"):
            sp.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key], cwd=work, check=True, timeout=10)
        incomplete = sp.run([sys.executable, "-B", args.driver.resolve(), "--public-key", "user.pub",
                             "--windows-host-signer", ""], cwd=work, capture_output=True, timeout=8, check=False)
        assert incomplete.returncode == 2 and b"--signer-public as the only host identity" in incomplete.stderr
        (work / "known_hosts").write_bytes(b"signer.test " + (work / "host.pub").read_bytes())
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = str(reserve.getsockname()[1])
        for match in (False, True):
            name = secrets.token_hex(12)
            cmd = [sys.executable, "-B", args.driver.resolve().with_name("host_signer_windows.py"), "--pipe", name,
                   "--worker-sid", sid, "--host-key", "host"]
            with sp.Popen(cmd, cwd=work, stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.PIPE, text=True) as signer:
                try:
                    ready = queue.Queue(1)
                    def announce(ready=ready, signer=signer):
                        ready.put(signer.stdout.readline().strip())
                    threading.Thread(target=announce, daemon=True).start()
                    assert ready.get(timeout=8) == "Host signer ready", signer.stderr.read()
                    check_anonymous_denial(name, work / "host")
                    worker = [sys.executable, "-B", args.driver.resolve(), "--port", port, "--public-key", "user.pub",
                              "--library", args.library.resolve(), "--windows-host-signer", name,
                              "--signer-public", "host.pub" if match else "user.pub"]
                    if not match:
                        failed = sp.run(worker, cwd=work, capture_output=True, timeout=8, check=False)
                        assert failed.returncode and b"pinned public" in failed.stderr, failed
                        continue
                    with listening(worker, work) as (proc, _):
                        assert signer.pid != proc.pid
                        result = sp.run(["ssh", "-F", "none", "-nT", "-p", port, "-i", "user", "-o", "BatchMode=yes",
                                         "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "StrictHostKeyChecking=yes",
                                         "-o", "HostKeyAlias=signer.test", "-o", "UserKnownHostsFile=known_hosts", "-o",
                                         "GlobalKnownHostsFile=none", "hotstone@127.0.0.1", "hotstone-test"], cwd=work,
                                        capture_output=True, timeout=15, check=True)
                        assert result.stdout.strip() == b"HotStone SSH test OK" and proc.wait(timeout=5) == 0
                    assert signer.wait(timeout=5) == 0, signer.stderr.read()
                finally:
                    if signer.poll() is None:
                        signer.terminate()
                    signer.wait(timeout=5)
        print("TXT-PRIV-W same Windows account, anonymous token denied key and pipe, empty signer and wrong pin rejected, pinned OpenSSH exec passed")


if __name__ == "__main__" and os.name == "nt":
    main()
