"""Install and exercise both login packages in a disposable Debian 13 overlay."""
import argparse
import contextlib
import os
import shutil
import socket
import subprocess as sp
import tempfile
import time
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]


def run(args, **kw):
    p = sp.run([str(x) for x in args], capture_output=True, timeout=30, check=False, **kw)
    if p.returncode:
        raise RuntimeError(f"{args} returned {p.returncode}\n{p.stdout[-800:]!r}\n{p.stderr[-1200:]!r}")
    return p.stdout


def main(base, scratch, native):
    # Refuse to touch the host's mount table or network listener namespace.
    for ns in ("mnt", "net"):
        if os.readlink("/proc/self/ns/" + ns) == os.readlink("/proc/1/ns/" + ns):
            raise RuntimeError("Run under unshare --mount --net --propagation private")
    top, upper, work = [scratch / p for p in ("root", "upper", "work")]
    for path in (top, upper, work):
        path.mkdir()
    run(["mount", "-t", "overlay", "overlay", "-o", f"lowerdir={base},upperdir={upper},workdir={work}", top])
    with contextlib.ExitStack() as clean:
        clean.callback(sp.run, ["umount", "-R", top], check=True)
        run(["mount", "--rbind", "/dev", top / "dev"])
        run(["mount", "-t", "proc", "proc", top / "proc"])
        run(["/usr/sbin/ip", "link", "set", "lo", "up"])
        root = ["/usr/sbin/chroot", top]
        user = "hs-login-qa"
        home = "/home/" + user
        account = [*root, "/usr/sbin/runuser", "-u", user, "--"]
        inbox = top / "opt/login-qa"
        inbox.mkdir()
        packages = [native / f"libsshhs-{role}1_0.12.0~beta.3-1_amd64.deb" for role in ("client", "server")]
        packages.extend(PROJECT / "output/login" / f"hotstone-{program}_0.1.0~preview.1-3_amd64.deb"
                        for program in ("client", "login"))
        for package in packages:
            shutil.copyfile(package, inbox / package.name)
        run([*root, "/usr/bin/dpkg", "-i", *["/opt/login-qa/" + p.name for p in packages]])
        run([*root, "/usr/sbin/useradd", "-m", "-s", "/bin/bash", user])
        run([*account, "/usr/bin/hotstone", "keygen", home + "/client", "--no-passphrase"])
        setup = [*account, "/usr/bin/hotstone-login-setup", "--authorize", home + "/client.pub",
                 "--listen", "127.0.0.1", "--port", "22"]
        enrolled = run(setup)
        original = (top / home[1:] / ".config/hotstone-login/host_ed25519").read_bytes()
        assert run(setup) == enrolled
        assert (top / home[1:] / ".config/hotstone-login/host_ed25519").read_bytes() == original
        run([*root, "/usr/bin/hotstone-login-listen", "--user", user, "--listen", "127.0.0.1", "--port", 22])
        run([*root, "/usr/bin/systemctl", "--root=/", "enable", "hotstone-login.socket"])
        assert run([*root, "/usr/bin/systemctl", "--root=/", "is-enabled", "hotstone-login.socket"]).strip() == b"enabled"
        conf = top / "etc/systemd/system"
        assert "ListenStream=127.0.0.1:22" in (conf / "hotstone-login.socket.d/listen.conf").read_text()
        assert ("User=" + user) in (conf / "hotstone-login@.service.d/account.conf").read_text()
        public = home + "/.config/hotstone-login/host_ed25519.pub"
        fingerprint = run([*account, "hotstone", "fingerprint", public]).decode().strip()
        run([*account, "hotstone", "profile", "debian", "--host", "127.0.0.1", "--port", "22", "--user", user,
             "--identity", home + "/client", "--host-key", public, "--fingerprint", fingerprint])
        worker = [*account, "/usr/bin/python3", "-I", "-B", "/usr/lib/hotstone-login/hotstone_logind.py"]
        with (scratch / "activation.log").open("w+b") as log:
            daemon = sp.Popen(["/usr/bin/systemd-socket-activate", "--listen=127.0.0.1:22", "--accept",
                               "--inetd", *worker], stdout=sp.DEVNULL, stderr=log)
            try:
                for _ in range(50):
                    with socket.socket() as sock:
                        if sock.connect_ex(("127.0.0.1", 22)) == 0:
                            break
                    time.sleep(.04)
                for _ in range(2):
                    assert run([*account, "hotstone", "exec", "debian", "id -un && pwd"]) == (user+"\n"+home+"\n").encode()
            finally:
                daemon.terminate()
                daemon.wait(timeout=5)
        print("LOGIN-09 PASS Debian " + (top / "etc/debian_version").read_text().strip()
              + " amd64: dpkg install, CLI keygen/enrollment, host key retained on repeat, system socket enabled, "
                "two native client/server logins on port 22 with ordinary account")
        # A separate reference listener inside the private network namespace.
        config = inbox / "sshd_config"
        config.write_text(f"ListenAddress 127.0.0.1\nPort 22044\nPidFile /run/hs-qa-sshd.pid\n"
                          f"HostKey {home}/.config/hotstone-login/host_ed25519\nAuthorizedKeysFile {home}/client.pub\n"
                          f"AllowUsers {user}\nUsePAM yes\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n"
                          "AuthenticationMethods publickey\nPermitRootLogin no\nDisableForwarding yes\n"
                          "Subsystem sftp internal-sftp\n")
        (top / "run/sshd").mkdir(mode=0o755, exist_ok=True)
        reference = sp.Popen([*root, "/usr/sbin/sshd", "-D", "-e", "-f", "/opt/login-qa/sshd_config"],
                             stderr=sp.PIPE)
        try:
            for _ in range(75):
                if reference.poll() is not None:
                    raise RuntimeError(reference.stderr.read().decode())
                with socket.socket() as sock:
                    if sock.connect_ex(("127.0.0.1", 22044)) == 0:
                        break
                time.sleep(.04)
            run([*account, "hotstone", "profile", "ref", "--host", "127.0.0.1", "--port", "22044", "--user", user,
                 "--identity", home + "/client", "--host-key", public, "--fingerprint", fingerprint])
            assert run([*account, "hotstone", "exec", "ref", "printf oracle"]) == b"oracle"
            run([*account, "hotstone", "put", "ref", home + "/client.pub", "reference-file"])
            run([*account, "hotstone", "get", "ref", "reference-file", home + "/download"])
            assert (top / home[1:] / "download").read_bytes() == (top / home[1:] / "client.pub").read_bytes()
        finally:
            reference.terminate()
            reference.wait(timeout=5)
        print("LOGIN-10 PASS packaged HotStone client against OpenSSH sshd and internal-sftp (exec and file round trip)")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rootfs", type=Path, help="Debian 13 root filesystem for the disposable overlay")
    parser.add_argument("--native-debs", type=Path, default=PROJECT / "build/interactive/english-layout/debs",
                        help="Directory holding the released client and server runtime debs")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="hotstone-login-trixie-") as directory:
        main(args.rootfs.resolve(strict=True), Path(directory), args.native_debs.resolve(strict=True))
