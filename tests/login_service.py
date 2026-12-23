"""Exercise the shipped applications through a temporary, real systemd system socket."""
import argparse
import contextlib
import fcntl
import hashlib
import os
import pty
import pwd
import runpy
import select
import shutil
import socket
import struct
import subprocess as sp
import sys
import tempfile
import termios
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKAGES = ROOT / "output" / "login"
SDK = "0.12.0-beta.4"


def command(args, *, check=True, **kwargs):
    p = sp.run([str(x) for x in args], capture_output=True, timeout=30, check=False, **kwargs)
    if check and p.returncode:
        raise RuntimeError(f"{args} returned {p.returncode}\n{p.stdout[-800:]!r}\n{p.stderr[-1200:]!r}")
    return p


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def choose_port(first, last):
    for port in range(first, last + 1):
        with socket.socket() as sock:
            try:
                sock.bind(("127.0.0.1", port))
            except OSError:
                continue
            return port
    raise RuntimeError("No free local test port")


def interactive(cli, env):
    master, slave = pty.openpty()
    def size(rows, cols):
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("4H", rows, cols, 0, 0))
    def expect(needle):
        buffer = bytearray()
        deadline = time.monotonic() + 8
        while needle not in buffer:
            timeout = deadline - time.monotonic()
            check(timeout > 0 and select.select([master], [], [], timeout)[0], (needle, bytes(buffer[-500:])))
            buffer.extend(os.read(master, 8192))
    try:
        size(24, 80)
        with sp.Popen([str(x) for x in [*cli, "shell", "qa"]], stdin=slave, stdout=slave, stderr=slave, env=env) as proc:
            try:
                check(select.select([master], [], [], 12)[0], "interactive shell did not present a prompt")
                os.write(master, b"stty -echo; printf 'HS%s\\n' READY\n")
                expect(b"HSREADY")
                size(39, 109)
                os.write(master, b"for i in 1 2 3 4 5; do stty size; sleep .1; done\n")
                expect(b"39 109")
                os.write(master, b"sh -c 'printf \"HS%s\\n\" BUSY; exec sleep 20'\n")
                expect(b"HSBUSY")
                os.write(master, b"\x03")
                time.sleep(.15)
                os.write(master, b"printf 'HS%s\\n' RESUMED\n")
                expect(b"HSRESUMED")
                os.write(master, b"exit 0\n")
                check(proc.wait(timeout=8) == 0, "shell exit")
            finally:
                if proc.poll() is None:
                    proc.kill()
    finally:
        os.close(master)
        os.close(slave)


@contextlib.contextmanager
def listener(work, owner, name, server, library):
    unit_dir = Path("/run/systemd/system")
    template = unit_dir / (name + "@.service")
    sock = unit_dir / (name + ".socket")
    conf = runpy.run_path(str(server / "listener_config.py"))
    configs = [unit_dir / (name + suffix) for suffix in ("@.service.d", ".socket.d")]
    orig = work / "pkg/usr/lib/systemd/system"
    installed = template.read_text() if template.exists() else None
    if installed is not None or sock.exists() or any(p.exists() for p in configs):
        raise RuntimeError("Test unit already exists")
    try:
        text = (orig / "hotstone-login@.service").read_text()
        text = text.replace("/usr/lib/hotstone-login/hotstone_logind.py",
                            f'"{server}/hotstone_logind.py" --config-dir "{work}/keys" --library "{library}"')
        template.write_text(text)
        shutil.copyfile(orig / "hotstone-login.socket", sock)
        def bind(port):
            conf["configure"](unit_dir, name, owner.pw_name, "127.0.0.1", port)
            command(["systemctl", "daemon-reload"])
            command(["systemd-analyze", "verify", sock, template])
            command(["systemctl", "restart", sock.name])
            command(["systemctl", "is-active", sock.name])
        yield bind
    finally:
        sp.run(["systemctl", "stop", sock.name, name + "@*.service"], capture_output=True, check=False)
        sp.run(["systemctl", "reset-failed", name + "@*.service"], capture_output=True, check=False)
        for path in (template, sock):
            path.unlink(missing_ok=True)
        for path in configs:
            if path.exists():
                for file in path.iterdir():
                    file.unlink()
                path.rmdir()
        sp.run(["systemctl", "daemon-reload"], check=True)


def test(work, owner, args):
    name = "hotstone-qa-" + str(os.getpid())
    for package in [PACKAGES / f"{name}_0.1.0~preview.1-3_amd64.deb" for name in ("hotstone-login", "hotstone-client")]:
        command(["dpkg-deb", "-x", package, work / "pkg"])
    server, client = [work / "pkg/usr/lib" / p for p in ("hotstone-login", "hotstone-client")]
    libs = {role: work / f"libsshhs_{role}.so.1" for role in ("server", "client")}
    with zipfile.ZipFile(ROOT / "output/sdk" / f"libsshHS-{SDK}-SDK-standalone.zip") as sdk:
        for library in libs.values():
            library.write_bytes(sdk.read("linux-x64/lib/" + library.name))
            library.chmod(0o644)
    uid, gid = owner.pw_uid, owner.pw_gid
    work.chmod(0o711)  # Only the test account and root can access its private data.
    def private(name):
        path = work / name
        path.mkdir(mode=0o700)
        os.chown(path, uid, gid)
        return path
    keys, local = private("keys"), private("client")
    env = dict(os.environ, HOME=owner.pw_dir, XDG_CONFIG_HOME=str(local))
    run_as = ["runuser", "-u", owner.pw_name, "--"]
    cli = [*run_as, "/usr/bin/python3", "-I", "-B", client / "hotstone.py", "--library", libs["client"]]
    def hot(*argv, **kw):
        return command([*cli, *argv], env=env, **kw)
    for key in ("host_ed25519", "user", "other"):
        hot("keygen", keys / key, "--no-passphrase")
    shutil.copyfile(keys / "user.pub", keys / "authorized_key.pub")
    os.chown(keys / "authorized_key.pub", uid, gid)
    pin = hot("fingerprint", keys / "host_ed25519.pub").stdout.decode().strip()
    def profile(label, port, user=owner.pw_name, identity="user", host="host_ed25519", **kw):
        fp = hot("fingerprint", keys / (host + ".pub")).stdout.decode().strip()
        return hot("profile", label, "--host", "127.0.0.1", "--port", str(port), "--user", user,
                   "--identity", keys / identity, "--host-key", keys / (host + ".pub"), "--fingerprint", fp,
                   "--update", **kw)
    port = choose_port(32782, 32900)
    with listener(work, owner, name, server, libs["server"]) as bind:
        try:
            bind(port)
            profile("qa", port)
            result = hot("exec", "qa", "id -un && pwd && printf err >&2 && exit 23", check=False)
            check((result.returncode, result.stdout.splitlines(), result.stderr) ==
                  (23, [owner.pw_name.encode(), owner.pw_dir.encode()], b"err"), result)
            shell = hot("shell", "qa", "--no-pty", input=b"printf 'normal-login\\n'\nexit\n")
            check(b"normal-login\n" in shell.stdout, shell)
            tty = hot("exec", "qa", "--pty", "test -t 0 && test -t 1 && tty && stty size && test -r /dev/tty")
            check(b"/dev/pts/" in tty.stdout and b"24 80" in tty.stdout, tty)
            print("LOGIN-01 PASS account, home, exit 23, stderr, shell, controlling PTY, dimensions", flush=True)
            interactive(cli, env)
            print("LOGIN-11 PASS interactive login shell, live resize to 109x39, Ctrl-C interrupted foreground job",
                  flush=True)

            linger = sp.Popen([str(x) for x in [*cli, "shell", "qa", "--no-pty"]], stdin=sp.PIPE, stdout=sp.PIPE,
                               stderr=sp.PIPE, env=env)
            started = time.monotonic()
            try:
                linger.stdin.write(b"printf 'first-session-ready\\n'\n")
                linger.stdin.flush()
                check(select.select([linger.stdout], [], [], 15)[0], "First login did not become ready")
                check(linger.stdout.readline() == b"first-session-ready\n", "First session is not ready")
                for i in range(3):
                    check(hot("exec", "qa", "printf reconnect").stdout == b"reconnect", i)
                print("LOGIN-02 PASS parallel login and three reconnects while first shell stays open", flush=True)
                for label, kwargs in (("baduser", {"user": "root"}), ("badkey", {"identity": "other"}),
                                      ("badpin", {"host": "other"})):
                    profile(label, port, **kwargs)
                    denied = hot("exec", label, "printf forbidden", check=False)
                    check(denied.returncode == 255 and not denied.stdout and
                          (b"host key" if label == "badpin" else b"authentication") in denied.stderr.lower(), denied)
                print("LOGIN-03 PASS refused wrong account, wrong client key, wrong server pin", flush=True)

                payload = os.urandom(320123)
                src = local / "payload"
                src.write_bytes(payload)
                os.chown(src, uid, gid)
                remote = work.relative_to(owner.pw_dir).as_posix() + "/client/share"
                hot("mkdir", "qa", remote)
                hot("put", "qa", src, remote + "/file")
                check(hot("put", "qa", src, remote + "/file", check=False).returncode == 255, "overwrite")
                check(hot("ls", "qa", remote).stdout.splitlines() == [b"file"], "remote listing or cleanup")
                hot("put", "qa", "--replace", src, remote + "/file")
                hot("mv", "qa", remote + "/file", remote + "/renamed")
                hot("get", "qa", remote + "/renamed", local / "copy")
                check((local / "copy").read_bytes() == payload, "SFTP round trip")
                hot("rm", "qa", remote + "/renamed")
                hot("rmdir", "qa", remote)
                echo = hot("exec", "qa", "cat", input=payload)
                check(echo.stdout == payload, "SSH window handling")
                print(f"LOGIN-04 PASS SFTP CRUD, atomic replacement and stdin echo, {len(payload)} bytes, "
                      f"SHA256 {hashlib.sha256(payload).hexdigest()}", flush=True)

                known = keys / "known_hosts"
                known.write_bytes(f"[127.0.0.1]:{port} ".encode() + (keys / "host_ed25519.pub").read_bytes())
                options = ["-F", "none", "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={known}",
                           "-o", "GlobalKnownHostsFile=none", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
                           "-o", "BatchMode=yes", "-i", str(keys / "user")]
                peer = owner.pw_name + "@127.0.0.1"
                result = command([*run_as, "ssh", *options, "-p", port, peer, "printf interop"])
                check(result.stdout == b"interop", result)
                command([*run_as, "sftp", *options, "-P", port, "-b", "-", peer], input=b"pwd\nquit\n")
                bare = {name: value for name, value in env.items() if name != "TERM"}
                result = command([*run_as, "ssh", *options, "-tt", "-p", port, peer,
                                  "tty && ! env | grep ^TERM= && echo TERM-unset"], env=bare, stdin=sp.DEVNULL)
                check(b"/dev/pts/" in result.stdout and b"TERM-unset" in result.stdout, result)
                print("LOGIN-05 PASS OpenSSH ssh and sftp against the packaged worker, terminal without TERM", flush=True)

                if args.windows:
                    windows = Path(shutil.which("python.exe") or "/mnt/c/Python314/python.exe")
                    def win(path):
                        return command(["wslpath", "-w", path]).stdout.decode().strip()
                    result = command([windows, "-B", win(ROOT / "tests/login_windows.py"), win(PACKAGES),
                                      win(keys), pin, port, owner.pw_name, remote])
                    print(result.stdout.decode().strip(), flush=True)
                if args.idle:
                    time.sleep(max(0, args.idle - (time.monotonic() - started)))
                out, err = linger.communicate(b"printf 'same-shell\\n'\nexit\n", timeout=15)
                check(linger.returncode == 0 and out == b"same-shell\n", (out, err, linger.returncode))
                print(f"LOGIN-06 PASS first shell continued after {time.monotonic()-started:.1f} seconds", flush=True)
            finally:
                if linger.poll() is None:
                    linger.kill()
                    linger.wait()
            low = choose_port(870, 899)
            bind(low)
            profile("qa", low)
            check(hot("exec", "qa", "id -u").stdout.strip() == str(uid).encode(), "privileged port login")
            with socket.socket() as sock:
                check(sock.connect_ex(("127.0.0.1", port)) != 0, "old endpoint is still bound")
            print(f"LOGIN-07 PASS port change {port} -> {low}, previous port closed, worker UID {uid}", flush=True)
        except BaseException:
            log = command(["journalctl", "--no-pager", "-n", "25", "-u", name + "@*.service"], check=False)
            print(log.stdout.decode(errors="replace")[-2600:], file=sys.stderr)
            raise


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--account", required=True, help="ordinary local WSL/Linux account used for the tests")
    parser.add_argument("--idle", type=int, default=0, help="minimum seconds to leave the first shell idle")
    parser.add_argument("--windows", action="store_true", help="also drive the Windows ZIP over WSL localhost")
    args = parser.parse_args()
    owner = pwd.getpwnam(args.account)
    if os.getuid() != 0 or owner.pw_uid == 0:
        parser.error("Use a local test system with systemd and specify an ordinary account")
    with tempfile.TemporaryDirectory(prefix=".hotstone-login-qa-", dir=owner.pw_dir) as work:
        test(Path(work), owner, args)
