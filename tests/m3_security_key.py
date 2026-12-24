"""P51 OpenSSH interop using its regression-only SK provider and a private agent.

Run on Linux, optionally with --windows in WSL for the native Windows DLL.
The Windows test uses the same isolated Linux signer; the CLI normally uses
the Windows OpenSSH named pipe. No physical device is involved in this suite.
"""

import argparse
import contextlib
import getpass
import importlib.util
import io
import json
import os
import shutil
import socket
import subprocess as sp
import sys
import tempfile
import threading
import time
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
from sdk_paths import current_sdk

SDK = current_sdk("client")
DRIVER = ROOT / "client/examples/hotstone-sk-client.py"
spec = importlib.util.spec_from_file_location("sk_client", DRIVER)
client = importlib.util.module_from_spec(spec)
spec.loader.exec_module(client)


@contextlib.contextmanager
def child(args, **kwargs):
    with sp.Popen(args, **kwargs) as proc:
        try:
            yield proc
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=5)


class Pipes:
    def recv(self, size):
        return os.read(sys.stdin.fileno(), size)

    def sendall(self, data):
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()


def run_case(transport, public, host, user, case, signer, sdk):
    calls = []

    def sign(blob, message):
        calls.append(True)
        if case == "cancel":
            raise KeyboardInterrupt
        if case == "timeout":
            raise TimeoutError
        if case == "wrong-message":
            message += b"test"
        return signer(blob, message)

    libpath = sdk / ("windows-x64/bin/sshhs_client.dll" if os.name == "nt" else "linux-x64/lib/libsshhs_client.so")
    key = client.read_public(Path(public), client.SK)
    pin = client.read_public(Path(host), b"ssh-ed25519")[1]
    if case == "wrong-host":
        # A wrong but well-formed pin must reach host authentication.
        other = client.read_public(Path(host).with_name("other-host.pub"), b"ssh-ed25519")[1]
        assert other != pin
        pin = other
    elif case == "invalid-host":
        pin = bytes(32)
    output = io.BytesIO()
    status = client.run_client(client.load_api(libpath), transport, user, "p51", pin,
                               key, case in ("uv", "missing-uv"), sign, stdout=output)
    return [status, len(calls), output.getvalue().decode()]


def windows_pipe_signature(blob, message, response):
    """Deliver this fixture's one agent reply over a private Windows byte pipe."""
    import _winapi
    import msvcrt
    import uuid

    name = r"\\.\pipe\libsshhs-p51-" + uuid.uuid4().hex
    reject_remote_clients = 8  # PIPE_REJECT_REMOTE_CLIENTS
    handle = _winapi.CreateNamedPipe(name, _winapi.PIPE_ACCESS_DUPLEX, reject_remote_clients, 1, 8192, 8192, 5000, 0)
    packet = client.field(b"\x0d" + client.field(blob) + client.field(message) + bytes(4))
    done = threading.Event()
    errors = []

    def serve():
        try:
            with os.fdopen(msvcrt.open_osfhandle(handle, os.O_BINARY), "r+b", buffering=0) as stream:
                try:
                    _winapi.ConnectNamedPipe(handle, overlapped=False)
                except OSError as exc:
                    if exc.winerror != 535:  # ERROR_PIPE_CONNECTED
                        raise
                if client.read_exact(stream, len(packet)) != packet:
                    raise ValueError("Unexpected test-agent request")
                stream.write(client.field(response))
                done.wait(5)
        except (OSError, ValueError, RuntimeError) as exc:
            errors.append(exc)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        with patch.object(client, "WINDOWS_AGENT_PIPE", name):
            return client.sign_with_agent(blob, message)
    finally:
        done.set()
        thread.join(timeout=6)
        if errors:
            raise errors[0]


def windows_worker(args):
    # sshd runs on the other end of stdin/stdout. Only the public test key and
    # this connection's signing request are passed to the private WSL agent.
    code = ("import os,runpy,sys; client=runpy.run_path(sys.argv[1]); "
            "os.environ['SSH_AUTH_SOCK']=sys.argv[2]; blob=bytes.fromhex(sys.argv[3]); "
            "sys.stdout.buffer.write(client['sign_with_agent'](blob,sys.stdin.buffer.read(8192)))")

    def sign(blob, message):
        proc = sp.run(["wsl.exe", "-d", args.distro, "--exec", "python3", "-B", "-c", code,
                       args.linux_driver, args.agent, blob.hex()], check=False, input=message, capture_output=True, timeout=15)
        if proc.returncode and b"AgentRefusal: Agent declined to sign" in proc.stderr:
            return windows_pipe_signature(blob, message, b"\x05")
        proc.check_returncode()
        return windows_pipe_signature(blob, message, b"\x0e" + client.field(proc.stdout))

    result = run_case(Pipes(), args.public, args.host, args.user, args.case, sign, args.sdk)
    print(json.dumps(result), file=sys.stderr)


def main(args):
    provider = args.provider.resolve(strict=True)
    if provider.name != "sk-dummy.so":
        raise ValueError("This test requires OpenSSH's sk-dummy.so regression provider")
    user = getpass.getuser()
    if not args.sdk.is_dir():
        raise SystemExit(f"Missing SDK at {args.sdk}. Use --sdk with the unpacked two-platform client SDK.")
    (ROOT / "build/m3").mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".p51-", dir=Path.home()) as private, \
         tempfile.TemporaryDirectory(prefix="p51-public-", dir=ROOT / "build/m3") as shared:
        work, shared = Path(private), Path(shared)
        sock = str(work / "agent")
        env = {"SSH_AUTH_SOCK": sock, "SSH_SK_PROVIDER": str(provider), "SSH_ASKPASS_REQUIRE": "never"}
        with patch.dict(os.environ, env), child(["ssh-agent", "-D", "-a", sock, "-P", str(provider)],
                                               stdout=sp.DEVNULL, stderr=sp.DEVNULL):
            for _ in range(100):
                if Path(sock).exists():
                    break
                time.sleep(0.02)
            for name, options in (("host", []), ("other-host", []), ("up", []), ("uv", ["verify-required"]),
                                  ("no-up", ["no-touch-required"]), ("absent", []), ("unlisted", [])):
                kind = ["-t", "ed25519"] if name in ("host", "other-host") else [
                    "-w", str(provider), "-t", "ed25519-sk", "-O", "application=ssh:libsshhs-p51"]
                for option in options:
                    kind += ["-O", option]
                sp.run(["ssh-keygen", "-q", "-N", "", "-f", name, *kind], cwd=work, check=True,
                       stdin=sp.DEVNULL, timeout=10)
                shutil.copyfile(work / (name + ".pub"), shared / (name + ".pub"))
                if name in ("up", "uv", "no-up"):
                    sp.run(["ssh-add", "-q", name], cwd=work, check=True, stdin=sp.DEVNULL, timeout=10)
            cfg = work / "sshd_config"
            cfg.write_text(f"HostKey {work}/host\nHostKeyAlgorithms ssh-ed25519\n"
                           f"AuthorizedKeysFile {work}/authorized\nAllowUsers {user}\n"
                           "AuthenticationMethods publickey\nPubkeyAcceptedAlgorithms sk-ssh-ed25519@openssh.com\n"
                           "DisableForwarding yes\nPermitTTY no\nPermitUserRC no\nForceCommand printf P51-ok\n")
            if not args.windows and args.sdk.resolve() == SDK.resolve():
                # No transport is needed to reject malformed input, and no signer should run.
                try:
                    run_case(None, shared / "up.pub", shared / "host.pub", user,
                             "invalid-host", None, args.sdk)
                except ValueError as exc:
                    if str(exc) != "Invalid SSH client configuration":
                        raise
                    print("P51 invalid host key rejected before connecting", flush=True)
                else:
                    raise AssertionError("Invalid host key accepted")
            for case, name, expected, calls in (
                ("up", "up", 0, 1), ("uv", "uv", 0, 1), ("missing-uv", "up", -7, 1),
                ("missing-up", "no-up", -7, 1), ("cancel", "up", -11, 1), ("timeout", "up", -10, 1),
                ("agent-refusal", "absent", -16, 1), ("wrong-message", "up", -3, 1),
                ("wrong-host", "up", -6, 0), ("probe-rejected", "unlisted", -7, 0),
            ):
                authorized = work / (("up" if case == "probe-rejected" else name) + ".pub")
                (work / "authorized").write_bytes((b"verify-required " if case == "uv" else b"") + authorized.read_bytes())
                transport, fd = socket.socketpair()
                with transport, fd, child(
                    ["/usr/sbin/sshd", "-i", "-e", "-f", str(cfg)], stdin=fd, stdout=fd, stderr=sp.PIPE
                ) as daemon:
                    fd.close()
                    if args.windows:
                        def winpath(p):
                            return sp.check_output(["wslpath", "-w", str(p)], text=True).strip()
                        cmd = ["python.exe", "-B", winpath(__file__), "--worker", "--public", winpath(shared / (name + ".pub")),
                               "--host", winpath(shared / "host.pub"), "--user", user, "--case", case, "--agent", sock,
                               "--linux-driver", str(DRIVER), "--distro", os.environ["WSL_DISTRO_NAME"],
                               "--sdk", winpath(args.sdk.resolve(strict=True))]
                        proc = sp.run(cmd, check=False, stdin=transport, stdout=transport, stderr=sp.PIPE, timeout=25)
                        if proc.returncode:
                            raise RuntimeError(proc.stderr.decode(errors="replace"))
                        result = json.loads(proc.stderr)
                    else:
                        transport.settimeout(12)
                        result = run_case(transport, shared / (name + ".pub"), shared / "host.pub",
                                          user, case, client.sign_with_agent, args.sdk)
                    transport.close()
                    daemon.wait(timeout=5)
                    assert result == [expected, calls, "P51-ok" if expected == 0 else ""], (case, result, daemon.stderr.read())
                    print(f"P51 {'windows' if args.windows else 'linux'} {case}: status {result[0]}, signer calls {calls}", flush=True)

            if not args.windows:
                (work / "authorized").write_bytes(b"verify-required " + (work / "uv.pub").read_bytes())
                sdk = args.sdk / "linux-x64"
                with socket.socket() as listener:
                    listener.bind(("127.0.0.1", 0))
                    listener.listen(1)
                    listener.settimeout(8)
                    cmd = [sys.executable, "-B", str(sdk / "examples/hotstone-sk-client.py"),
                           "--library", str(sdk / "lib/libsshhs_client.so"), "--user", user,
                           "--port", str(listener.getsockname()[1]), "--host-key", str(work / "host.pub"),
                           "--public-key", str(work / "uv.pub"), "--require-uv", "127.0.0.1", "p51"]
                    with child(cmd, stdout=sp.PIPE, stderr=sp.PIPE) as cli:
                        conn, _ = listener.accept()
                        with conn, child(["/usr/sbin/sshd", "-i", "-e", "-f", str(cfg)],
                                         stdin=conn, stdout=conn, stderr=sp.PIPE) as daemon:
                            conn.close()
                            out, err = cli.communicate(timeout=15)
                            assert (cli.returncode, out) == (0, b"P51-ok"), (cli.returncode, out, err)
                            assert daemon.wait(timeout=5) == 0, daemon.stderr.read()
                print("P51 linux packaged CLI, loopback TCP, --require-uv: P51-ok, exit 0", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sdk", type=Path, default=SDK, help="client SDK root with linux-x64 and windows-x64")
    if "--worker" in sys.argv:
        parser.add_argument("--worker", action="store_true")
        for option in ("public", "host", "user", "case", "agent", "linux-driver", "distro"):
            parser.add_argument("--" + option, required=True)
        windows_worker(parser.parse_args())
    else:
        parser.add_argument("--provider", type=Path, required=True)
        parser.add_argument("--windows", action="store_true")
        main(parser.parse_args())
