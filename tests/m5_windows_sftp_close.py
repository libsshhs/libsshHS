"""P32/P67: confirm SFTP integrity and channel closure across repeated native Windows logins."""
import argparse
import hashlib
import os
import shutil
import struct
import subprocess as sp
import sys
import tempfile
import time
from pathlib import Path

from m3_host_identity import listening
from m4_parallel_exec import ROOT, sdk
from m5_forward import port


def wait_for_server_result(log, index):
    deadline = time.monotonic() + 4
    while time.monotonic() < deadline:
        outcomes = [line for line in log if line.startswith(
            ("Authenticated exec test completed.", "Session ended (", "Connection ended ("))]
        if len(outcomes) > index:
            return outcomes[index]
        time.sleep(.025)
    raise TimeoutError(f"Missing server outcome for SFTP batch {index + 1}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--second-ssh", type=Path, required=True)
    args = parser.parse_args()
    if os.name != "nt":
        parser.error("run with native Windows Python")
    system_ssh = shutil.which("ssh.exe")
    if not system_ssh:
        parser.error("Windows OpenSSH ssh.exe is required")
    peers = [Path(system_ssh), args.second_ssh.resolve(strict=True)]
    versions = [sp.run([peer, "-V"], capture_output=True, text=True, check=True).stderr.strip() for peer in peers]
    assert versions[0] != versions[1], versions
    server = sdk("server", True) / "bin"
    library = server / "sshhs_server.dll"
    print("HotStone server", hashlib.sha256(library.read_bytes()).hexdigest(), flush=True)
    for version in versions:
        print(version, flush=True)
    with tempfile.TemporaryDirectory(prefix="sftp-close-", dir=ROOT / "build/m5") as temp:
        folder = Path(temp)
        sid = sp.check_output(["powershell.exe", "-NoProfile", "-Command",
                               "[Security.Principal.WindowsIdentity]::GetCurrent().User.Value"], text=True).strip()
        sp.run(["icacls", folder, "/inheritance:r", "/grant:r", f"*{sid}:(OI)(CI)F"], check=True, stdout=sp.DEVNULL)
        for name in ("host", "user"):
            sp.run([peers[0].with_name("ssh-keygen.exe"), "-q", "-t", "ed25519", "-N", "", "-f", name],
                   cwd=folder, check=True, timeout=10)
        (folder / "known_hosts").write_bytes(b"m5-close " + (folder / "host.pub").read_bytes())
        share = folder / "share"
        share.mkdir()
        payload = b"".join(hashlib.shake_256(b"libsshHS M4 SFTP v1" + struct.pack(">Q", i)).digest(32768)
                           for i in range(128))
        (folder / "source.bin").write_bytes(payload)
        print("P67 payload", len(payload), hashlib.sha256(payload).hexdigest(), flush=True)
        endpoint = str(port())
        command = [sys.executable, "-B", server / "hotstone-testserver.py", "--library", library,
                   "--host-key", "host", "--public-key", "user.pub", "--sftp-root", share, "--port", endpoint,
                   "--completed-connections", "16"]
        log = []
        outcomes = []
        with listening(command, folder, transcript=log) as (daemon, _):
            for i in range(16):
                ssh = peers[i % 2]
                local = folder / "download.bin"
                remote = share / "payload.bin"
                local.unlink(missing_ok=True)
                remote.unlink(missing_ok=True)
                peer = sp.run([ssh.with_name("sftp.exe"), "-S", ssh, "-vvv", "-b", "-", "-F", "none",
                               "-B", "32768", "-R", "1", "-P", endpoint, "-i", "user",
                               "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
                               "-o", "StrictHostKeyChecking=yes", "-o", "HostKeyAlias=m5-close",
                               "-o", "UserKnownHostsFile=known_hosts", "-o", "GlobalKnownHostsFile=none",
                               "hotstone@127.0.0.1"], cwd=folder, input=b"put source.bin payload.bin\nget payload.bin download.bin\nbye\n",
                              capture_output=True, timeout=20, check=False)
                if peer.returncode:
                    raise RuntimeError(f"SFTP batch {i + 1} exited {peer.returncode}: {peer.stderr[-500:]!r}")
                assert local.read_bytes() == remote.read_bytes() == payload
                assert b"send packet: type 97" in peer.stderr and b"receive packet: type 97" in peer.stderr
                outcome = wait_for_server_result(log, i)
                outcomes.append(outcome)
                print(f"{i + 1:02} {versions[i % 2].split(',')[0]} file matches, client exit 0, "
                      f"SSH CLOSE sent and received, server: {outcome}", flush=True)
            assert outcomes == ["Authenticated exec test completed."] * 16
            assert daemon.wait(timeout=5) == 0
        print("P32/P67 16 authenticated sessions, 16 verified round trips, server exit 0.", flush=True)


if __name__ == "__main__":
    main()
