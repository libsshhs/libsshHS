"""P32. Run a private, uninstalled Windows OpenSSH reference server on loopback."""
import argparse
import getpass
import os
import socket
import subprocess as sp
import sys
import tempfile
import time
from pathlib import Path

from m3_host_identity import listening
from m4_parallel_exec import ROOT, child, sdk
from m5_forward import port
from sdk_paths import generate, m0
from sftp_client import open_file, read_at, status, worker


def wait_for_log_release(path):
    deadline = time.monotonic() + 10
    while True:
        try:
            path.rename(path.with_suffix(".closed"))
            return
        except PermissionError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(.05)


def native_openssh_client(ssh, work):
    server = sdk("server", True) / "bin"
    known = work / "known_hosts"
    known.write_text("m5-win " + (work / "host.pub").read_text(), encoding="ascii")
    endpoint = str(port())
    with listening([sys.executable, "-B", server / "hotstone-testserver.py", "--library", server / "sshhs_server.dll",
                    "--host-key", work / "host", "--public-key", work / "user.pub", "--port", endpoint], work) as (daemon, _):
        response = sp.run([ssh, "-F", "none", "-nT", "-p", endpoint, "-i", work / "user",
                           "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
                           "-o", "StrictHostKeyChecking=yes", "-o", "HostKeyAlias=m5-win",
                           "-o", "GlobalKnownHostsFile=none", "-o", "UserKnownHostsFile=" + known.as_posix(),
                           "hotstone@127.0.0.1", "hotstone-test"], capture_output=True, timeout=12,
                          creationflags=sp.CREATE_NO_WINDOW, check=False)
        assert response.returncode == 0 and response.stdout.strip() == b"HotStone SSH test OK", response.stderr
        assert daemon.wait(timeout=8) == 0
    print("P32 native Windows OpenSSH client to packaged HotStone server, pinned host, fixed reply and exit 0")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sshd",required=True,type=Path)
    sshd = parser.parse_args().sshd.resolve(strict=True)
    subsystem = sshd.with_name("sftp-server.exe").resolve(strict=True)
    assert os.name == "nt"
    python_deps = ROOT / "build/m3/python"
    if python_deps.is_dir():
        os.environ["PYTHONPATH"] = os.pathsep.join(filter(None, (str(python_deps), os.getenv("PYTHONPATH"))))
    with tempfile.TemporaryDirectory(prefix="sshd-",dir=ROOT/"build/m5") as temp:
        work = Path(temp)
        sid = sp.check_output(["powershell.exe","-NoProfile","-Command",
            "[Security.Principal.WindowsIdentity]::GetCurrent().User.Value"],text=True).strip()
        sp.run(["icacls.exe",work,"/inheritance:r","/grant:r",f"*{sid}:(OI)(CI)F"],check=True,stdout=sp.DEVNULL)
        for key in ("host","user"):
            generate(work,key,"ssh-keygen")
        n = port()
        marker = work/"reference.bin"
        payload = bytes(range(251))*257
        marker.write_bytes(payload)
        account = getpass.getuser().lower()
        conf = work/"sshd_config"
        conf.write_text(f'Port {n}\nListenAddress 127.0.0.1\nHostKey "{(work/"host").as_posix()}"\n'
                        f'AuthorizedKeysFile "{(work/"user.pub").as_posix()}"\nAllowUsers {account}\n'
                        f'PidFile "{(work/"sshd.pid").as_posix()}"\nAuthenticationMethods publickey\n'
                        f'PasswordAuthentication no\nDisableForwarding yes\nPermitTTY no\n'
                        f'Subsystem sftp "{subsystem.as_posix()}" -R\n'
                        f'ForceCommand "{subsystem.as_posix()}" -R\n',encoding="utf-8")
        transcript = work/"reference.log"
        print("P32",sp.run([sshd,"-V"],capture_output=True,text=True, check=True).stderr.strip(),flush=True)
        try:
            with transcript.open("wb") as out, child([sshd,"-D","-ddd","-e","-f",conf],
                    cwd=sshd.parent,stdout=out,stderr=out,stdin=sp.DEVNULL,creationflags=sp.CREATE_NO_WINDOW) as daemon:
                end = time.monotonic()+10
                while b"Server listening on 127.0.0.1" not in transcript.read_bytes():
                    if daemon.poll() is not None or time.monotonic() > end:
                        raise RuntimeError("The private Windows OpenSSH daemon did not start")
                    time.sleep(.03)
                client = sdk("client",True)
                def read_fixture():
                    handle = yield from open_file(("/"+marker.as_posix()).encode(),1)
                    actual = yield from read_at(handle,0,len(payload))
                    assert actual == payload
                    yield from status(4,handle)
                try:
                    with socket.create_connection(("127.0.0.1",n),timeout=10) as transport:
                        worker(work,account,client/"bin/sshhs_client.dll",client/"beispiel/hotstone-sk-client.py",
                               requests=read_fixture(),transport=transport)
                finally:
                    daemon.wait(timeout=12)
        finally:
            # The Windows session child can retain stderr briefly after its supervisor exits.
            if transcript.exists():
                wait_for_log_release(transcript)
        print("HotStone",m0.source_version(),"native Windows client, pinned host, read-only SFTP READ and CLOSE,",
              len(payload),"verified bytes; both processes finished")
        native_openssh_client(sshd.with_name("ssh.exe"), work)


if __name__ == "__main__":
    main()
