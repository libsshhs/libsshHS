"""P52 server interop. Run under Linux, or from WSL with --windows for the native DLL."""

import argparse
import base64
import contextlib
import hashlib
import io
import json
import os
import runpy
import shlex
import shutil
import socket
import sqlite3
import subprocess as sp
import sys
import tempfile
import time
from pathlib import Path

from m3_host_identity import listening
from sdk_paths import current_sdk

ROOT = Path(__file__).resolve().parents[1]
APP = "ssh:libsshhs-p52"


def loopback_port():
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        return str(reserve.getsockname()[1])


def signed_counters(platform, driver, library, fixture, scratch, client_library, host_key):
    """The OpenSSH regression provider only emits a fixed positive counter."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    client = runpy.run_path(str(ROOT / "Client Bibiliothek/beispiel/hotstone-sk-client.py"))
    sdk = current_sdk("Client Bibiliothek") / platform
    api = client["load_api"](Path(client_library or sdk / (
        "bin/sshhs_client.dll" if os.name == "nt" else "lib/libsshhs_client.so")))
    host = client["read_public"](fixture / "host.pub", b"ssh-ed25519")[1]
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    field, algo, app = client["field"], client["SK"], APP.encode()
    blob = field(algo) + field(public) + field(app)
    pubfile = scratch / "counter.pub"
    pubfile.write_bytes(algo + b" " + base64.b64encode(blob) + b"\n")
    db = scratch / "zero.sqlite"
    for counter, allowed in ((0, True), (0, True), (7, True), (6, False), (7, False), (0, False), (8, True)):
        def sign(identity, message, counter=counter):
            assert identity == blob
            flags_counter = bytes([5]) + counter.to_bytes(4, "big")
            signature = key.sign(hashlib.sha256(app).digest() + flags_counter + hashlib.sha256(message).digest())
            return field(algo) + field(signature) + flags_counter

        port = loopback_port()
        cmd = [sys.executable, "-B", str(driver), "--library", str(library), "--port", port, "--host-key",
               str(host_key), "--security-key", str(pubfile), "--require-uv", "--sk-counter-db", str(db)]

        def login(port, sign):
            with socket.create_connection(("127.0.0.1", int(port)), timeout=10) as conn:
                output = io.BytesIO()
                status = client["run_client"](api, conn, "hotstone", "hotstone-test", host, (blob, public, app),
                                              True, sign, stdout=output)
            return status, output.getvalue().strip()

        with listening(cmd, scratch) as (proc, _):
            if counter == 8:
                # A second process holds the write lock. This login is denied without a
                # counter update and the same listener serves the next connection.
                with contextlib.closing(sqlite3.connect(db, isolation_level=None)) as other:
                    other.execute("BEGIN IMMEDIATE")
                    assert login(port, sign) == (-7, b"")
                    other.execute("ROLLBACK")
                print(f"W4 {platform} locked counter database: login denied, listener alive", flush=True)
            result = status, _ = login(port, sign)
            assert result == ((0, b"HotStone SSH test OK") if allowed else (-7, b""))
            if allowed:
                assert proc.wait(timeout=5) == 0
        print(f"P52 {platform} signed counter {counter}: status {status}", flush=True)
    with contextlib.closing(sqlite3.connect(db)) as check:
        assert check.execute("SELECT counter FROM sk_counters").fetchall() == [(8,)]


def controller(cfg):
    windows = os.name == "nt"
    platform = "windows-x64" if windows else "linux-x64"
    sdk = current_sdk("Server Bibliothek") / platform
    driver = Path(cfg["driver"] or sdk / ("bin" if windows else "beispiel") / "hotstone-testserver.py")
    library = Path(cfg["library"] or sdk / ("bin/sshhs_server.dll" if windows else "lib/libsshhs_server.so"))
    fixture = Path(cfg["native_work"])
    ssh = ["ssh"]
    proxy = []
    if windows:
        # OpenSSH and its isolated agent run in WSL. Plink supplies only the byte
        # transport to Windows loopback. The server process is managed natively.
        ssh = ["wsl.exe", "-d", cfg["distro"], "--cd", cfg["work"], "--exec", "ssh"]
        proxy = ["-o", "ProxyCommand=" + shlex.quote(cfg["plink"]) + " -batch -raw -P %p 127.0.0.1"]
        deps = ROOT / "build/m3/python"
        if deps.exists():
            os.environ["PYTHONPATH"] = str(deps)
            sys.path.insert(0, str(deps))
    with tempfile.TemporaryDirectory(prefix="p52-server-") as tmp:
        host_key = fixture / "host"
        if windows:
            # Protect the native test directory before copying any private data.
            sid = json.loads(sp.check_output(["powershell.exe", "-NoProfile", "-Command",
                "[Security.Principal.WindowsIdentity]::GetCurrent().User.Value | ConvertTo-Json"], text=True))
            sp.run(["icacls", tmp, "/inheritance:r", "/grant:r", f"*{sid}:(OI)(CI)F"], check=True)
            # Python's native 0700 directory also grants the OWNER RIGHTS pseudo-SID.
            # Keep the explicit account grant for children with a verified owner.
            sp.run(["icacls", tmp, "/remove:g", "*S-1-3-4"], check=True)
            host_key = Path(tmp) / "host"
            # Open the destination on NTFS so it inherits the private directory's ACL.
            with (fixture / "host").open("rb") as source, host_key.open("xb") as target:
                shutil.copyfileobj(source, target)
        db = Path(tmp) / "counters.sqlite"
        for case, enrolled, offered, uv, account, allow, probe in (
            ("presence", "up", "up", False, "hotstone", True, True),
            ("counter after restart", "up", "up", False, "hotstone", False, True),
            ("verification", "uv", "uv", True, "hotstone", True, True),
            ("missing verification", "up", "up", True, "hotstone", False, True),
            ("missing presence", "no-up", "no-up", False, "hotstone", False, True),
            ("different application", "other-app", "up", False, "hotstone", False, False),
            ("different key", "up", "uv", False, "hotstone", False, False),
            ("different account", "uv", "uv", False, "other", False, True),
            ("ordinary Ed25519 key", "uv", "plain", False, "hotstone", False, False),
        ):
            port = loopback_port()
            cmd = [sys.executable, "-B", str(driver), "--library", str(library), "--port", port,
                   "--host-key", str(host_key), "--security-key", str(fixture / (enrolled + ".pub"))]
            # Use a fresh policy store for independent negative flag tests.
            if case in ("presence", "counter after restart", "verification"):
                cmd += ["--sk-counter-db", str(db)]
            if uv:
                cmd += ["--require-uv"]
            with listening(cmd, fixture) as (proc, _):
                result = sp.run([*ssh, "-F", "none", "-nTvv", "-p", port, "-i", offered + ".pub",
                                 "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
                                 "-o", "IdentityAgent=" + cfg["sock"], "-o", "HostKeyAlias=p52.test",
                                 "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=known_hosts",
                                 "-o", "GlobalKnownHostsFile=none", "-o", "PreferredAuthentications=publickey",
                                 *proxy, account + "@127.0.0.1", "hotstone-test"], check=False,
                                cwd=fixture, capture_output=True, timeout=15)
                assert (b"Server accepts key:" in result.stderr) == probe, result.stderr
                assert result.returncode == (0 if allow else 255), result.stderr
                if allow:
                    assert result.stdout.strip() == b"HotStone SSH test OK" and proc.wait(timeout=5) == 0
                else:
                    assert not result.stdout and b"Permission denied (publickey)" in result.stderr, result.stderr
            print(f"P52 {platform} {case}: SSH {result.returncode}, key probe {probe}", flush=True)
        with contextlib.closing(sqlite3.connect(db)) as check:
            rows = check.execute("SELECT account,application,counter FROM sk_counters").fetchall()
            assert rows == [(b"hotstone", APP.encode(), 0x12345678)] * 2, rows
        print(f"P52 {platform} persisted signed counter 0x12345678 for two separate credentials", flush=True)
        signed_counters(platform, driver, library, fixture, Path(tmp), cfg["client_library"], host_key)


def run(args):
    provider = args.provider.resolve(strict=True)
    if provider.name != "sk-dummy.so":
        raise ValueError("Use the OpenSSH regression provider sk-dummy.so")
    with tempfile.TemporaryDirectory(prefix="p52-") as tmp:
        work = Path(tmp)
        sock = str(work / "agent")
        env = dict(os.environ, SSH_AUTH_SOCK=sock, SSH_SK_PROVIDER=str(provider), SSH_ASKPASS_REQUIRE="never")
        agent = sp.Popen(["ssh-agent", "-D", "-a", sock, "-P", str(provider)], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
        try:
            for _ in range(100):
                if Path(sock).exists():
                    break
                time.sleep(0.02)
            for name, options in (("host", []), ("plain", []), ("up", []), ("uv", ["verify-required"]),
                                  ("no-up", ["no-touch-required"])):
                kind = ["-t", "ed25519"] if name in ("host", "plain") else [
                    "-w", str(provider), "-t", "ed25519-sk", "-O", "application=" + APP]
                for option in options:
                    kind += ["-O", option]
                sp.run(["ssh-keygen", "-q", *kind, "-N", "", "-f", name], cwd=work, env=env, check=True, timeout=10)
                if name != "host":
                    sp.run(["ssh-add", "-q", name], cwd=work, env=env, check=True, timeout=10)
            public = (work / "host.pub").read_bytes()
            (work / "known_hosts").write_bytes(b"p52.test " + public)
            # Enroll the same Ed25519 public key under a different application.
            name, encoded, *_ = (work / "up.pub").read_bytes().split()
            original = base64.b64decode(encoded, validate=True)
            assert original.endswith(APP.encode())
            alternate = original[:-len(APP)] + b"ssh:libsshhs-xxx"
            assert len(alternate) == len(original)
            (work / "other-app.pub").write_bytes(name + b" " + base64.b64encode(alternate) + b"\n")
            cfg = {"work": tmp, "native_work": tmp, "sock": sock, "driver": args.driver,
                   "library": args.library, "client_library": args.client_library}
            if args.windows:
                def winpath(p):
                    return sp.check_output(["wslpath", "-w", str(p)], text=True).strip()
                cfg.update(native_work=winpath(work), distro=os.environ["WSL_DISTRO_NAME"],
                           plink=shutil.which("plink.exe") or "/mnt/c/Program Files/PuTTY/plink.exe")
                for field in ("driver", "library", "client_library"):
                    if cfg[field]:
                        cfg[field] = winpath(Path(cfg[field]).resolve(strict=True))
                sp.run(["python.exe", "-B", winpath(__file__), "--controller"], input=json.dumps(cfg),
                       text=True, check=True, timeout=180)
            else:
                controller(cfg)
        finally:
            agent.terminate()
            agent.wait(timeout=5)


if __name__ == "__main__":
    if sys.argv[1:] == ["--controller"]:
        controller(json.load(sys.stdin))
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--provider", required=True, type=Path)
        parser.add_argument("--windows", action="store_true")
        parser.add_argument("--driver")
        parser.add_argument("--library")
        parser.add_argument("--client-library", help="use this P51-capable client for the signed counter fixtures")
        run(parser.parse_args())
