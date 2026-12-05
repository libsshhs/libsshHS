"""Exercise installed role packages with private keys and stdio-only OpenSSH peers."""

import argparse
import errno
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

from m1_test import generate, process, require

ROOT = Path(__file__).resolve().parents[1]
KEX = {
    1: "mlkem768x25519-sha256",
    2: "sntrup761x25519-sha512",
    4: "sntrup761x25519-sha512@openssh.com",
    8: "curve25519-sha256",
}
CIPHERS = {1: "chacha20-poly1305@openssh.com", 2: "aes256-gcm@openssh.com"}
COMMAND = "hotstone-m1"
ERR = b"M1-ERR\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ssh", default="ssh")
    parser.add_argument("--sshd", default="/usr/sbin/sshd")
    parser.add_argument(
        "--windows", action="store_true", help="Drive Windows executables from WSL"
    )
    parser.add_argument(
        "--live", action="store_true", help="Run the default profile only"
    )
    parser.add_argument("--bundle", type=Path)
    parser.add_argument("--sdk-version", help="test the two versioned SDKs in the project")
    parser.add_argument(
        "--legacy-m1",
        action="store_true",
        help="Add both policies against archived M1 peers",
    )
    opt = parser.parse_args()
    base = opt.bundle.resolve() if opt.bundle else ROOT
    plat = "windows-x64" if opt.windows else "linux-x64"

    def role(name):
        if opt.bundle:
            sdk = base / name
            examples = sdk / "examples"
            if not examples.is_dir():
                examples = sdk / "beispiel"
        else:
            from m0 import sdk_milestone

            milestone = sdk_milestone(opt.sdk_version) if opt.sdk_version else "m2"
            sdk = base / name / "packages" / milestone / plat
            examples = sdk / "examples"
        return (sdk / "bin" if opt.windows else examples) / (name + (".exe" if opt.windows else ""))

    client, server = role("client"), role("server")
    helper = base / "m1_sshd.py" if opt.bundle else ROOT / "tests/m1_sshd.py"
    user = getpass.getuser()
    version = sp.run(
        [opt.ssh, "-V"], capture_output=True, check=True, text=True
    ).stderr.strip()
    print(plat, version, flush=True)
    for name, exe in [("client", client), ("server", server)]:
        lib = (
            exe.parent / (f"sshhs_{name}.dll")
            if opt.windows
            else exe.parent.parent / "lib" / f"libsshhs_{name}.so"
        )
        print(name, hashlib.sha256(lib.read_bytes()).hexdigest(), flush=True)
    work_parent = ROOT / "build/m2" if opt.windows else None
    with (
        tempfile.TemporaryDirectory(prefix="hotstone-keys-") as keys,
        tempfile.TemporaryDirectory(dir=work_parent, prefix="hotstone-peer-") as work,
    ):
        keys, work = Path(keys), Path(work)
        for key in ["user", "host"]:
            generate(keys, key, "ssh-keygen")
            for suffix in [".seed", ".pub.raw"]:
                shutil.copyfile(keys / (key + suffix), work / (key + suffix))
        (keys / "known_hosts").write_text(
            "hotstone-test "
            + " ".join((keys / "host.pub").read_text().split()[:2])
            + "\n"
        )

        def run(
            role_name,
            k,
            c,
            *,
            pq=False,
            bulk=True,
            default=False,
            deny=False,
            attempts=None,
            peer_rekey=False,
        ):
            env = {
                **os.environ,
                "HS_M2": "1",
                "HS_FLAGS": "2" if pq else "0",
                "HS_KEX": str(0 if default else k),
                "HS_CIPHER": str(0 if default else c),
            }
            if bulk:
                env.update(HS_REKEY="0" if peer_rekey else "4096", HS_BULK="1")
            if attempts:
                env["HS_ATTEMPTS"] = str(attempts)
            if peer_rekey:
                env["HS_WAIT_INPUT"] = "1"
            if opt.windows:
                forward = ":".join(v for v in env if v.startswith("HS_"))
                env["WSLENV"] = forward + (
                    ":" + env["WSLENV"] if env.get("WSLENV") else ""
                )
            for name in [
                "client.trace",
                "server.trace",
                "remote.stdout",
                "remote.stderr",
            ]:
                (work / name).unlink(missing_ok=True)
            peer_k = KEX[k] if not opt.live else "default"
            peer_c = CIPHERS[c] if not opt.live else "default"
            if role_name == "client":
                args = [
                    sys.executable,
                    str(helper),
                    opt.sshd,
                    str(keys),
                    "user",
                    peer_k,
                    peer_c,
                    "bulk" if bulk else "small",
                ]
                if peer_rekey:
                    args.append("peer-rekey")
                with (
                    (keys / "peer.log").open("wb") as log,
                    process(
                        args, cwd=keys, stdin=sp.PIPE, stdout=sp.PIPE, stderr=log
                    ) as peer,
                ):
                    with process(
                        [client, user, COMMAND, "stdio", "host.pub.raw"],
                        cwd=work,
                        env=env,
                        stdin=peer.stdout,
                        stdout=peer.stdin,
                        stderr=sp.PIPE,
                    ) as local:
                        peer.stdout.close()
                        peer.stdin.close()
                        rc = local.wait(timeout=25)
                    peer.wait(timeout=25)
                out = (
                    (work / "remote.stdout").read_bytes()
                    if (work / "remote.stdout").exists()
                    else b""
                )
                err = (
                    (work / "remote.stderr").read_bytes()
                    if (work / "remote.stderr").exists()
                    else b""
                )
            else:
                args = [
                    opt.ssh,
                    "-F",
                    "none",
                    "-nT",
                    "-E",
                    str(keys / "peer.log"),
                    "-o",
                    "LogLevel=DEBUG2",
                    "-o",
                    "IdentityAgent=none",
                    "-o",
                    "IdentitiesOnly=yes",
                    "-o",
                    "BatchMode=yes",
                    "-o",
                    "StrictHostKeyChecking=yes",
                    "-o",
                    "GlobalKnownHostsFile=none",
                    "-o",
                    "UserKnownHostsFile=known_hosts",
                    "-o",
                    "HostKeyAlias=hotstone-test",
                    "-i",
                    "user",
                ]
                if not opt.live:
                    args += ["-o", "KexAlgorithms=" + peer_k, "-c", peer_c]
                if peer_rekey:
                    args += ["-o", "RekeyLimit=1K"]
                (keys / "peer.log").unlink(missing_ok=True)
                with socket.socket() as listener:
                    listener.bind(("127.0.0.1", 0))
                    listener.listen(1)
                    listener.settimeout(8)
                    args += [
                        "-p",
                        str(listener.getsockname()[1]),
                        user + "@127.0.0.1",
                        COMMAND,
                    ]
                    with process(
                        args, cwd=keys, env=env, stdout=sp.PIPE, stderr=sp.PIPE
                    ) as peer:
                        sock, _ = listener.accept()
                        with (
                            sock,
                            process(
                                [server, user, COMMAND, "stdio", "host.pub.raw"],
                                cwd=work,
                                env=env,
                                stdin=sp.PIPE,
                                stdout=sp.PIPE,
                                bufsize=0,
                            ) as local,
                        ):

                            def incoming():
                                try:
                                    while data := sock.recv(32768):
                                        local.stdin.write(data)
                                except (BrokenPipeError, OSError):
                                    pass
                                finally:
                                    local.stdin.close()

                            def outgoing():
                                try:
                                    while data := local.stdout.read(32768):
                                        sock.sendall(data)
                                except (BrokenPipeError, OSError):
                                    pass
                                finally:
                                    try:
                                        sock.shutdown(socket.SHUT_WR)
                                    except OSError as exc:
                                        if exc.errno != errno.ENOTCONN:
                                            raise

                            readers = [
                                threading.Thread(target=fn, daemon=True)
                                for fn in (incoming, outgoing)
                            ]
                            for thread in readers:
                                thread.start()
                            out, err = peer.communicate(timeout=25)
                            local.wait(timeout=10)
                            for thread in readers:
                                thread.join(timeout=3)
                            rc = peer.returncode
            trace = (work / (role_name + ".trace")).read_text().splitlines()
            log = (keys / "peer.log").read_text(errors="replace")
            detail = (role_name, k, c, rc, trace, len(out), err[:160], log[-1200:])
            if deny:
                require(
                    rc != 23
                    and trace[-1] == "RESULT -4 0"
                    and "SIGN" not in trace
                    and "EXEC" not in trace,
                    detail,
                )
            elif attempts:
                require(
                    rc != 23 and "EXEC" not in trace and trace[-1] == "RESULT -7 0",
                    detail,
                )
            else:
                require(
                    (rc, out, err) == (23, b"X" * 49152 if bulk else b"M1-OUT\n", ERR),
                    detail,
                )
                require(trace[-1] == "RESULT 0 23", detail)
                _, method, _, ctos, _, stoc, _, strict, _, exchanges = trace[-2].split()
                method, ctos, stoc = map(int, (method, ctos, stoc))
                require(strict == "1" and int(exchanges) >= (2 if bulk else 1), detail)
                if not opt.live:
                    require((method, ctos, stoc) == (k, c, c), detail)
                for token in [
                    "algorithm: " + KEX[method],
                    "client->server cipher: " + CIPHERS[ctos],
                    "server->client cipher: " + CIPHERS[stoc],
                ]:
                    require(token in log, detail)
                require(
                    trace.count("EXEC" if role_name == "server" else "TRUST") == 1,
                    detail,
                )
            print(
                role_name,
                peer_k,
                peer_c,
                trace[-2],
                trace[-1],
                len(out),
                "stdout bytes",
                flush=True,
            )

        if opt.legacy_m1:
            if opt.windows or opt.bundle:
                parser.error("--legacy-m1 uses the archived Linux test hosts")
            for direction in ("client", "server"):
                for optional in (False, True):
                    for name in (
                        "client.trace",
                        "server.trace",
                        "remote.stdout",
                        "remote.stderr",
                    ):
                        (work / name).unlink(missing_ok=True)
                    old = "server" if direction == "client" else "client"
                    current = client if direction == "client" else server
                    fixture = [user, COMMAND, "stdio", "host.pub.raw"]
                    with process(
                        [ROOT / "build/m1/linux-x64" / old, *fixture],
                        cwd=work,
                        stdin=sp.PIPE,
                        stdout=sp.PIPE,
                    ) as peer:
                        with process(
                            [current, *fixture],
                            cwd=work,
                            env={
                                **os.environ,
                                "HS_M2": "1",
                                "HS_FLAGS": str(int(optional)),
                            },
                            stdin=peer.stdout,
                            stdout=peer.stdin,
                        ) as local:
                            peer.stdout.close()
                            peer.stdin.close()
                            local.wait(timeout=20)
                        peer.wait(timeout=20)
                    t = (work / (direction + ".trace")).read_text().splitlines()
                    require(
                        t[-1] == ("RESULT 0 23" if optional else "RESULT -4 0")
                        and "STRICT 0" in t[-2],
                        t,
                    )
                    print(
                        "archived M1",
                        direction,
                        "optional",
                        optional,
                        *t[-2:],
                        flush=True,
                    )
        for direction in ["client", "server"]:
            if opt.live:
                run(direction, 8, 2, default=True, bulk=False)
                continue
            for k in KEX:
                for c in CIPHERS:
                    run(direction, k, c)
            run(direction, 8, 2, default=True, bulk=False)
            run(direction, 8, 2, default=True, pq=True, deny=True, bulk=False)
        if not opt.live:
            run("server", 8, 2, bulk=False, attempts=1)
            for direction in ("client", "server"):
                run(direction, 1, 1, peer_rekey=True)
    print("Both roles passed.", flush=True)


if __name__ == "__main__":
    main()
