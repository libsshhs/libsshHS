"""Local interop matrix. Tests never change an account's keys or sshd configuration."""

import argparse
import base64
import contextlib
import getpass
import hashlib
import os
import shutil
import socket
import subprocess as sp
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WIN = os.name == "nt"
TARGET = "windows-x64" if WIN else "linux-x64"
MILESTONE = os.environ.get("HS_REGRESSION_MILESTONE", "m1")
BUILD = ROOT / "build" / MILESTONE / TARGET
OUT, ERR = b"M1-OUT\n", b"M1-ERR\n"
COMMAND = "hotstone-m1"
ENV = os.environ.copy()
if WIN:
    bins = [
        ROOT / p / "paket" / MILESTONE / TARGET / "bin"
        for p in ("Client Bibiliothek", "Server Bibliothek")
    ]
    ENV["PATH"] = os.pathsep.join(map(str, bins)) + os.pathsep + ENV["PATH"]


def require(condition, detail):
    if not condition:
        raise RuntimeError(detail)


def negotiated(log):
    for token in (
        "algorithm: curve25519-sha256",
        "host key algorithm: ssh-ed25519",
        "client->server cipher: aes256-gcm@openssh.com",
        "server->client cipher: aes256-gcm@openssh.com",
    ):
        require(token in log, "Negotiation missing " + token)
    print(
        "KEX curve25519-sha256 / host ssh-ed25519 / both directions aes256-gcm@openssh.com",
        flush=True,
    )


def generate(directory, name, keygen):
    sp.run(
        [keygen, "-q", "-t", "ed25519", "-N", "", "-f", name],
        cwd=directory,
        check=True,
        timeout=15,
    )
    encoded = (directory / name).read_bytes().splitlines()[1:-1]
    blob = base64.b64decode(b"".join(encoded))
    pos = len(b"openssh-key-v1\0")

    def field():
        nonlocal pos
        size = int.from_bytes(blob[pos : pos + 4], "big")
        pos += 4
        value = blob[pos : pos + size]
        pos += size
        return value

    require(
        blob[:pos] == b"openssh-key-v1\0" and field() == b"none" and field() == b"none",
        "key format",
    )
    field()
    pos += 4
    field()
    blob = field()
    pos = 8
    require(field() == b"ssh-ed25519", "key type")
    public = field()
    secret = field()
    require(
        len(public) == 32 and len(secret) == 64 and public == secret[32:], "key length"
    )
    for suffix, data in [(".pub.raw", public), (".seed", secret[:32])]:
        path = directory / (name + suffix)
        path.write_bytes(data)
        path.chmod(0o600)


@contextlib.contextmanager
def process(args, **kw):
    p = sp.Popen(list(map(str, args)), **kw)
    guard = threading.Timer(30, lambda: p.kill() if p.poll() is None else None)
    guard.start()
    try:
        yield p
    finally:
        guard.cancel()
        if p.poll() is None:
            p.kill()
        p.wait()
        for stream in (p.stdout, p.stdin, p.stderr):
            if stream:
                stream.close()


def trace(directory, role):
    path = directory / (role + ".trace")
    return path.read_text().splitlines() if path.exists() else []


def wslpath(path):
    return (
        sp.check_output(
            ["wsl.exe", "-d", "Ubuntu-24.04", "--exec", "wslpath", "-u", str(path)]
        )
        .decode()
        .strip()
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--sshd", required=True, help="absolute Linux sshd reference executable"
    )
    parser.add_argument("--ssh", default="ssh")
    parser.add_argument(
        "--reference-ssh",
        help="Linux ssh for the Windows server cross-check (default: next to sshd)",
    )
    parser.add_argument("--keygen", default="ssh-keygen")
    opt = parser.parse_args()
    client = BUILD / ("client.exe" if WIN else "client")
    server = BUILD / ("server.exe" if WIN else "server")
    if MILESTONE == "m2":
        sub = "bin" if WIN else "beispiel"
        client = ROOT / "Client Bibiliothek/paket/m2" / TARGET / sub / client.name
        server = ROOT / "Server Bibliothek/paket/m2" / TARGET / sub / server.name
    localuser = (
        getpass.getuser()
        if not WIN
        else sp.check_output(["wsl.exe", "-d", "Ubuntu-24.04", "--exec", "id", "-un"])
        .decode()
        .strip()
    )
    print(
        "HotStone",
        TARGET,
        "OpenSSH client:",
        sp.run(
            [opt.ssh, "-V"], capture_output=True, text=True, check=True
        ).stderr.strip(),
        flush=True,
    )
    print("sshd", opt.sshd, flush=True)
    for folder, role in [
        ("Client Bibiliothek", "client"),
        ("Server Bibliothek", "server"),
    ]:
        lib = (
            ROOT
            / folder
            / "paket"
            / MILESTONE
            / TARGET
            / ("bin" if WIN else "lib")
            / (f"sshhs_{role}.dll" if WIN else f"libsshhs_{role}.so")
        )
        print(role, hashlib.sha256(lib.read_bytes()).hexdigest())
    with tempfile.TemporaryDirectory(prefix="libsshhs-interop-") as d:
        wd = Path(d)
        for key in ("host", "user", "other"):
            generate(wd, key, opt.keygen)
        peer = ROOT / "tests/m1_sshd.py"
        prefix = [sys.executable, str(peer), opt.sshd, str(wd)]
        if WIN:
            prefix = [
                "wsl.exe",
                "-d",
                "Ubuntu-24.04",
                "--exec",
                "python3",
                wslpath(peer),
                opt.sshd,
                wslpath(wd),
            ]

        def clear():
            for n in ("server.trace", "client.trace", "remote.stdout", "remote.stderr"):
                (wd / n).unlink(missing_ok=True)

        def output():
            require(
                (wd / "remote.stdout").read_bytes() == OUT
                and (wd / "remote.stderr").read_bytes() == ERR,
                "channel streams",
            )

        def to_openssh(
            label,
            expected,
            pin="host.pub.raw",
            authorized="user",
            kex="default",
            extra=None,
        ):
            clear()
            with (
                (wd / "peer.log").open("wb") as errors,
                process(
                    prefix + [authorized, kex],
                    cwd=wd,
                    stdin=sp.PIPE,
                    stdout=sp.PIPE,
                    stderr=errors,
                ) as remote,
            ):
                with process(
                    [client, localuser, COMMAND, "stdio", pin],
                    cwd=wd,
                    stdin=remote.stdout,
                    stdout=remote.stdin,
                    stderr=sp.PIPE,
                    env={**ENV, **(extra or {})},
                ) as c:
                    remote.stdin.close()
                    remote.stdout.close()
                    c.wait(timeout=25)
                remote.wait(timeout=25)
            t = trace(wd, "client")
            expected_line = "RESULT 0 23" if expected == 0 else f"RESULT {expected} 0"
            require(
                t and t[-1] == expected_line,
                (
                    label,
                    c.returncode,
                    t,
                    (wd / "peer.log").read_text(errors="replace")[-1400:],
                ),
            )
            if expected == 0:
                output()
                require(t[:2] == ["TRUST", "SIGN"], t)
                negotiated((wd / "peer.log").read_text(errors="replace"))
            if expected in (-4, -5, -6, -10, -11, -9):
                require("SIGN" not in t, t)
            print(label, expected_line, flush=True)

        to_openssh("P03 client -> sshd", 0)
        to_openssh("P04 unknown host", -5, pin="unknown")
        to_openssh("P05 changed host", -6, pin="other.pub.raw")
        to_openssh("P06 client KEX mismatch", -4, kex="diffie-hellman-group14-sha256")
        to_openssh("P07 user key refused", -7, authorized="other")
        for label, stage, reason in [
            ("P73 pending trust", 4, -11),
            ("P73 pending sign", 3, -11),
        ]:
            to_openssh(
                label,
                reason,
                extra={"HS_M1_STOP_EVENT": str(stage), "HS_M1_REASON": str(reason)},
            )
        for label, reason in [("P20 read deadline", -10), ("P20 peer EOF", -9)]:
            clear()
            with socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                listener.listen(1)
                listener.settimeout(8)
                port = listener.getsockname()[1]
                with process(
                    [client, localuser, COMMAND, str(port), "host.pub.raw"],
                    cwd=wd,
                    env={**ENV, "HS_M1_DEADLINE": "1"},
                ) as c:
                    conn, _ = listener.accept()
                    with conn:
                        if reason == -9:
                            conn.recv(255)
                            conn.shutdown(socket.SHUT_RDWR)
                        c.wait(timeout=5)
            require(trace(wd, "client") == [f"RESULT {reason} 0"], label)
            print(label, reason, flush=True)

        def to_hotstone(label, case="exec"):
            clear()
            opts = {**ENV, "HS_M1_FRAGMENT": "1"} if case == "both" else ENV
            with process(
                [server, localuser, COMMAND, "0", "host.pub.raw"],
                cwd=wd,
                stdout=sp.PIPE,
                stderr=sp.PIPE,
                env=opts,
            ) as s:
                port = s.stdout.readline().strip()
                require(port.isdigit(), (label, "listener", port))
                if case in ("both", "pair"):
                    c = sp.run(
                        [client, localuser, COMMAND, port.decode(), "host.pub.raw"],
                        cwd=wd,
                        env=opts,
                        timeout=20,
                        check=False,
                        capture_output=True,
                    )
                    require(
                        c.returncode == 23,
                        (label, trace(wd, "client"), trace(wd, "server")),
                    )
                    output()
                else:
                    pub = (wd / "host.pub").read_text().split()[:2]
                    (wd / "known_hosts").write_text(
                        "hotstone-test " + " ".join(pub) + "\n"
                    )
                    who = "other-account" if case == "account" else localuser
                    identity = {"key": "other", "probe": "query.pub"}.get(case, "user")
                    if case == "probe":
                        shutil.copyfile(wd / "user.pub", wd / "query.pub")
                    diagnostics = wd / "ssh.log"
                    diagnostics.unlink(missing_ok=True)
                    args = [
                        opt.ssh,
                        "-F",
                        "none",
                        "-T",
                        "-E",
                        str(diagnostics),
                        "-o",
                        "ConnectTimeout=5",
                        "-o",
                        "BatchMode=yes",
                        "-o",
                        "IdentitiesOnly=yes",
                        "-o",
                        "IdentityAgent=none",
                        "-o",
                        "UserKnownHostsFile=known_hosts",
                        "-o",
                        "GlobalKnownHostsFile=none",
                        "-o",
                        "StrictHostKeyChecking=yes",
                        "-o",
                        "HostKeyAlias=hotstone-test",
                        "-o",
                        "UpdateHostKeys=no",
                        *(
                            ["-o", "KexAlgorithms=diffie-hellman-group14-sha256"]
                            if case == "kex"
                            else []
                        ),
                        "-o",
                        "LogLevel=DEBUG2",
                        "-i",
                        identity,
                        "-p",
                        port.decode(),
                        who + "@127.0.0.1",
                    ]
                    if case != "shell":
                        args.append("other-command" if case == "command" else COMMAND)
                    c = sp.run(
                        args,
                        cwd=wd,
                        stdin=sp.DEVNULL,
                        capture_output=True,
                        timeout=20,
                        check=False,
                    )
                    if case == "exec":
                        require(
                            (c.returncode, c.stdout, c.stderr) == (23, OUT, ERR),
                            (
                                label,
                                c.returncode,
                                c.stdout,
                                c.stderr,
                                trace(wd, "server"),
                            ),
                        )
                        negotiated(diagnostics.read_text(errors="replace"))
                    else:
                        require(
                            c.returncode != 23 and c.stdout != OUT,
                            (label, c.returncode, c.stdout),
                        )
                        if case == "probe":
                            require(
                                "Server accepts key:"
                                in diagnostics.read_text(errors="replace"),
                                label,
                            )
                s.wait(timeout=10)
                t = trace(wd, "server")
                require(
                    t and t.count("EXEC") == int(case in ("both", "pair", "exec")),
                    (label, t),
                )
                if case in ("both", "pair", "exec"):
                    require(t[-1] == "RESULT 0 23", t)
                if case == "kex":
                    require(t[-1] == "RESULT -4 0", t)
                print(label, "handler", t.count("EXEC"), t[-1], flush=True)

        for label, case in [
            ("P09/P12 OpenSSH -> server", "exec"),
            ("P06 server KEX mismatch", "kex"),
            ("P11 wrong account", "account"),
            ("P11 wrong key", "key"),
            ("P12 unsigned accepted key", "probe"),
            ("P13 wrong command", "command"),
            ("P13 shell", "shell"),
            ("P14 native pair", "pair"),
            ("P08/P14 fragmented native pair", "both"),
        ]:
            to_hotstone(label, case)
        if WIN:
            clear()
            app = wd / "embedded-server"
            app.mkdir()
            shutil.copyfile(server, app / "server.exe")
            for dll in (
                ROOT / "Server Bibliothek/paket" / MILESTONE / "windows-x64/bin"
            ).glob("*.dll"):
                shutil.copyfile(dll, app / dll.name)
            helper = wslpath(ROOT / "tests/m1_wsl_client.py")
            ssh = opt.reference_ssh or (
                Path(opt.sshd).as_posix().rsplit("/", 1)[0] + "/ssh"
            )
            proof = sp.check_output(
                [
                    "wsl.exe",
                    "-d",
                    "Ubuntu-24.04",
                    "--exec",
                    "python3",
                    helper,
                    ssh,
                    wslpath(wd),
                ],
                timeout=30,
            ).decode()
            negotiated(proof)
            require(
                trace(wd, "server") == ["SIGN", "EXEC", "RESULT 0 23"],
                trace(wd, "server"),
            )
            print(
                "P09 Linux pinned ssh -> Windows DLL",
                proof.splitlines()[0],
                "exit 23",
                flush=True,
            )
    print("M1 interop cases passed.", flush=True)


if __name__ == "__main__":
    main()
