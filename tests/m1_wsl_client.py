"""Run a version-pinned Linux ssh against the Windows C server on a duplex pipe."""

import getpass
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ssh, directory = sys.argv[1:]
fixture = Path(directory)
user = getpass.getuser()
with tempfile.TemporaryDirectory(prefix="hotstone-ssh-") as temp:
    private = Path(temp)
    shutil.copyfile(fixture / "user", private / "identity")
    (private / "identity").chmod(0o600)
    host = (fixture / "host.pub").read_text().split()[:2]
    (private / "known_hosts").write_text("hotstone-test " + " ".join(host) + "\n")
    server = fixture / "embedded-server/server.exe"
    launch = (
        "cd "
        + shlex.quote(directory)
        + " && exec "
        + shlex.join([str(server), user, "hotstone-m1", "stdio", "host.pub.raw"])
    )
    proxy = shlex.join(["/bin/sh", "-c", launch])
    test = subprocess.run(
        [
            ssh,
            "-F",
            "none",
            "-T",
            "-n",
            "-E",
            "ssh.log",
            "-o",
            "LogLevel=DEBUG2",
            "-o",
            "ProxyCommand=" + proxy,
            "-o",
            "HostKeyAlias=hotstone-test",
            "-o",
            "UserKnownHostsFile=known_hosts",
            "-o",
            "GlobalKnownHostsFile=none",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "IdentityAgent=none",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "BatchMode=yes",
            "-i",
            "identity",
            user + "@hotstone-test",
            "hotstone-m1",
        ],
        cwd=private,
        capture_output=True,
        timeout=20,
        check=False,
    )
    if (test.returncode, test.stdout, test.stderr) != (23, b"M1-OUT\n", b"M1-ERR\n"):
        raise RuntimeError(
            (
                test.returncode,
                test.stdout,
                test.stderr,
                (private / "ssh.log").read_text()[-1200:],
            )
        )
    print(
        subprocess.run(
            [ssh, "-V"], capture_output=True, text=True, check=True
        ).stderr.strip()
    )
    for line in (private / "ssh.log").read_text().splitlines():
        if line.startswith("debug1: kex:") and any(
            k in line for k in ("algorithm:", "cipher:")
        ):
            print(line)
