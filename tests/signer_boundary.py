"""Verify the Linux host signer and a separately credentialed SSH worker using disposable keys."""

import argparse
import os
import pwd
import shutil
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

from m3_host_identity import listening


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--library", type=Path, required=True)
    parser.add_argument("--worker-user", default="nobody")
    args = parser.parse_args()
    if not sys.platform.startswith("linux") or os.geteuid() != 0:
        parser.error("Use an isolated Linux test environment with root and an ordinary worker account.")
    account = pwd.getpwnam(args.worker_user)
    source = Path(__file__).resolve().parents[1] / "Server Bibliothek/beispiel/hotstone-testserver.py"
    with tempfile.TemporaryDirectory() as name:
        base = Path(name)
        base.chmod(0o711)
        private = base / "private"
        private.mkdir(mode=0o700)
        driver = base / "driver.py"
        shutil.copyfile(source, driver)
        driver.chmod(0o644)
        for key in ("host", "user"):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key],
                           cwd=private, check=True, timeout=10)
        public = base / "user.pub"
        shutil.copyfile(private / "user.pub", public)
        public.chmod(0o644)
        (private / "known_hosts").write_bytes(b"signer.test " + (private / "host.pub").read_bytes())
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = str(reserve.getsockname()[1])
        cmd = [sys.executable, "-IB", driver, "--worker-user", account.pw_name, "--library", args.library.resolve(),
               "--host-key", private / "host", "--public-key", public, "--port", port]
        with listening(cmd, private) as (monitor, _):
            pid = int(Path(f"/proc/{monitor.pid}/task/{monitor.pid}/children").read_text().strip())
            status = dict(l.split(":", 1) for l in Path(f"/proc/{pid}/status").read_text().splitlines() if ":" in l)
            assert list(map(int, status["Uid"].split())) == [account.pw_uid] * 4
            assert list(map(int, status["Gid"].split())) == [account.pw_gid] * 4
            assert not status["Groups"].split() and int(status["CapEff"], 16) == 0
            assert int(status["NoNewPrivs"]) == 1
            check = subprocess.run(["test", "-r", private / "host"], user=account.pw_uid, group=account.pw_gid,
                                   extra_groups=[], check=False)
            assert check.returncode == 1
            result = subprocess.run(["ssh", "-F", "none", "-nT", "-p", port, "-i", "user", "-o", "BatchMode=yes",
                                     "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
                                     "-o", "StrictHostKeyChecking=yes", "-o", "HostKeyAlias=signer.test",
                                     "-o", "UserKnownHostsFile=known_hosts", "-o", "GlobalKnownHostsFile=none",
                                     "hotstone@127.0.0.1", "hotstone-test"], cwd=private,
                                    capture_output=True, timeout=10, check=True)
            assert result.stdout == b"HotStone SSH test OK\r\n" and monitor.wait(timeout=5) == 0
            print(f"Signer uid 0, SSH worker uid {account.pw_uid}, key inaccessible, pinned OpenSSH exec passed.")


if __name__ == "__main__":
    main()
