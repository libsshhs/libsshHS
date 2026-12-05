"""P53: both native roles against OpenSSH. Use --windows from WSL for the DLLs."""

import argparse
import contextlib
import ctypes as C
import getpass
import hashlib
import os
import queue
import runpy
import shlex
import shutil
import struct
import subprocess as sp
import sys
import tempfile
import threading
import time
from pathlib import Path

from sdk_paths import current_sdk

ROOT = Path(__file__).resolve().parents[1]
PATTERN = bytes(range(256))


def sdk(role, windows):
    folder = "Client Bibiliothek" if role == "client" else "Server Bibliothek"
    return current_sdk(folder) / ("windows-x64" if windows else "linux-x64")


def winpath(path):
    return sp.check_output(["wslpath", "-w", str(path)], text=True).strip()


@contextlib.contextmanager
def host_identity(work, windows):
    if not windows:
        yield work / "host"
        return
    # Native Windows requires an owner-only NTFS key; the WSL home is a UNC share.
    temp = sp.check_output(["python.exe", "-c", "import tempfile; print(tempfile.gettempdir())"], text=True).strip()
    parent = sp.check_output(["wslpath", "-u", temp], text=True).strip()
    with tempfile.TemporaryDirectory(dir=parent) as tmp:
        private = Path(tmp)
        sid = sp.check_output(["powershell.exe", "-NoProfile", "-Command",
                               "[Security.Principal.WindowsIdentity]::GetCurrent().User.Value"], text=True).strip()
        sp.run(["icacls.exe", winpath(private), "/inheritance:r", "/grant:r", f"*{sid}:(OI)(CI)F"],
               stdout=sp.DEVNULL, check=True)
        shutil.copyfile(work / "host", private / "host")
        yield private / "host"


@contextlib.contextmanager
def child(command, **kwargs):
    with sp.Popen(command, **kwargs) as proc:
        try:
            yield proc
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=8)


def client_worker(work, user, library):
    if os.name == "nt":
        sys.path.insert(0, str(ROOT / "build/m3/python"))
    from cryptography.hazmat.primitives import serialization

    driver = runpy.run_path(str(ROOT / "Client Bibiliothek/beispiel/hotstone-sk-client.py"))
    lib = driver["load_api"](library)
    ptr = C.c_void_p
    lib.libsshHS_client_set_exec_channels.argtypes = [ptr, C.POINTER(C.c_char_p), C.c_size_t, C.c_uint32]
    lib.libsshHS_client_request_rekey.argtypes = [ptr]
    lib.libsshHS_client_transport_info_v2.argtypes = [ptr, C.POINTER(driver["Transport"])]
    key = serialization.load_ssh_private_key((work / "user").read_bytes(), password=None)
    raw = lambda name: driver["read_public"](work / (name + ".pub"), b"ssh-ed25519")[1]
    cfg_type, key_type = driver["Config"], driver["KEY"]
    cfg = cfg_type(C.sizeof(cfg_type), user.encode(), b"slow",
                   key_type.from_buffer_copy(raw("host")), key_type.from_buffer_copy(raw("user")), 1)
    policy = driver["Policy"](size=C.sizeof(driver["Policy"]))
    ctx = lib.libsshHS_client_new()
    assert ctx
    try:
        commands = (C.c_char_p * 2)(b"slow", b"quick")
        window = 8192
        assert lib.libsshHS_client_configure(ctx, C.byref(policy)) == 0
        assert lib.libsshHS_client_set_exec_channels(ctx, commands, 2, window) == 0
        assert lib.libsshHS_client_start(ctx, C.byref(cfg)) == 0
        outstanding = bytearray()
        peak = 0
        received = 0
        digest = hashlib.sha256()
        errors = [bytearray(), bytearray()]
        quick_output = bytearray()
        completed = []
        exchanged = driver["Transport"](size=C.sizeof(driver["Transport"]))
        event = driver["Event"]()
        while True:
            kind = lib.libsshHS_client_next(ctx, C.byref(event))
            if kind <= 0:
                assert kind == 0 and completed == [(1, 7), (0, 23)], (kind, completed)
                break
            answer = b""
            ident = event.value
            if kind == 1:
                answer = os.read(sys.stdin.fileno(), min(event.length, 65536))
                assert answer, "sshd closed early"
            elif kind == 2:
                sys.stdout.buffer.write(C.string_at(event.data, event.length))
                sys.stdout.buffer.flush()
            elif kind == 3:
                answer = key.sign(C.string_at(event.data, event.length))
            elif kind == 4:
                pass
            elif kind in (15, 16):
                data = C.string_at(event.data, event.length)
                if ident == 0 and kind == 15:
                    received += len(data)
                    if not completed:
                        outstanding.extend(data)
                        peak = max(peak, len(outstanding))
                        assert peak <= window
                        if peak == window:
                            assert lib.libsshHS_client_request_rekey(ctx) == 0
                            (work / "gate").touch()
                    else:
                        digest.update(data)
                        answer = struct.pack(">I", len(data))
                else:
                    (errors[ident] if kind == 16 else quick_output).extend(data)
                    answer = struct.pack(">I", len(data))
            elif kind == 17:
                status = struct.unpack(">I", C.string_at(event.data, event.length))[0]
                completed.append((ident, status))
                if ident == 1:
                    assert received == peak == window
                    assert lib.libsshHS_client_transport_info_v2(ctx, C.byref(exchanged)) == 0 and exchanged.exchanges >= 2
                    # Bytes buffered before the pause precede any newly delivered bytes.
                    digest.update(outstanding)
            elif kind == 18:
                if completed and outstanding:
                    answer = struct.pack(">II", 0, len(outstanding))
                    outstanding.clear()
                else:
                    answer = b"\x01"  # synchronous stdio driver; READ waits for the next byte
            else:
                raise AssertionError(kind)
            assert lib.libsshHS_client_reply(ctx, answer, len(answer)) == 0
        assert received == 262144 and digest.digest() == hashlib.sha256(PATTERN * 1024).digest()
        assert quick_output == b"short ok" and errors == [b"slow stderr", b"quick stderr"]
        print(f"P53 client: one connection, short exit 7 before slow exit 23, held {peak}/{window}, "
              f"exchanges at short close {exchanged.exchanges}, verified {received} bytes SHA256 {digest.hexdigest()}",
              file=sys.stderr)
    finally:
        lib.libsshHS_client_free(ctx)


def client_case(work, args):
    user = getpass.getuser()
    handler = work / "handler.py"
    handler.write_text("import os,sys,time\nfrom pathlib import Path\n"
                       "if os.environ['SSH_ORIGINAL_COMMAND']=='slow':\n"
                       " sys.stdout.buffer.write(bytes(range(256))*1024); sys.stdout.flush()\n"
                       " sys.stderr.write('slow stderr'); sys.exit(23)\n"
                       f"gate=Path({str(work / 'gate')!r})\n"
                       "for _ in range(1000):\n"
                       " if gate.exists(): break\n"
                       " time.sleep(.01)\n"
                       "assert gate.exists(); sys.stdout.write('short ok'); sys.stderr.write('quick stderr'); sys.exit(7)\n")
    conf = work / "sshd_config"
    conf.write_text(f"HostKey {work}/host\nAuthorizedKeysFile {work}/user.pub\nAllowUsers {user}\n"
                    "AuthenticationMethods publickey\nHostKeyAlgorithms ssh-ed25519\nDisableForwarding yes\n"
                    f"PermitTTY no\nPermitUserRC no\nForceCommand /usr/bin/python3 -B {handler}\n")
    as_path = winpath if args.windows else str
    library = Path(args.client_library or sdk("client", args.windows) / (
        "bin/sshhs_client.dll" if args.windows else "lib/libsshhs_client.so")).resolve()
    cmd = ["python.exe" if args.windows else sys.executable, "-B", as_path(__file__), "--worker",
           as_path(work), user, as_path(library)]
    with (work / "sshd.log").open("wb") as log, child(
        ["/usr/sbin/sshd", "-i", "-e", "-f", str(conf)], stdin=sp.PIPE, stdout=sp.PIPE, stderr=log
    ) as daemon:
        p = sp.run(cmd, check=False, stdin=daemon.stdout, stdout=daemon.stdin, stderr=sp.PIPE, timeout=40)
        daemon.stdout.close()
        daemon.stdin.close()
        assert p.returncode == 0, (p.stderr, (work / "sshd.log").read_text())
        print(p.stderr.decode().strip(), flush=True)


def server_case(work, args, host_key):
    windows = args.windows
    as_path = winpath if windows else str
    location = sdk("server", windows)
    script = Path(args.driver or location / ("bin" if windows else "beispiel") / "hotstone-testserver.py").resolve()
    library = Path(args.server_library or location / (
        "bin/sshhs_server.dll" if windows else "lib/libsshhs_server.so")).resolve()
    port_cmd = "import socket; s=socket.socket(); s.bind(('127.0.0.1',0)); print(s.getsockname()[1])"
    python = "python.exe" if windows else sys.executable
    port = sp.check_output([python, "-c", port_cmd], text=True).strip()
    env = os.environ.copy()
    options = []
    if windows:
        env["PYTHONIOENCODING"] = "utf-8"
        env["PYTHONPATH"] = str(ROOT / "build/m3/python")
        env["WSLENV"] = "PYTHONIOENCODING:PYTHONPATH/p:" + env.get("WSLENV", "")
        plink = shutil.which("plink.exe") or "/mnt/c/Program Files/PuTTY/plink.exe"
        options = ["-o", "ProxyCommand=" + shlex.quote(plink) + " -batch -raw -P %p 127.0.0.1"]
    cmd = [python, "-B", as_path(script), "--library", as_path(library), "--public-key", as_path(work / "user.pub"),
           "--host-key", as_path(host_key), "--parallel-exec", "--port", port]
    with child(cmd, stdout=sp.PIPE, stderr=sp.STDOUT, text=True, env=env) as server:
        lines, seen = queue.Queue(), []
        def read():
            for line in server.stdout:
                lines.put(line.strip())
            lines.put(None)
        threading.Thread(target=read, daemon=True).start()
        def until(predicate):
            deadline = time.monotonic() + 18
            while True:
                try:
                    line = lines.get(timeout=max(.01, deadline - time.monotonic()))
                except queue.Empty:
                    raise AssertionError(("server timeout", seen[-10:])) from None
                assert line is not None, seen
                seen.append(line)
                if predicate(line):
                    return line
        until(lambda line: line.startswith("Listening on "))
        ctl = str(work / "master")
        common = ["ssh", "-F", "none", "-S", ctl, "-p", port]
        endpoint = "hotstone@127.0.0.1"
        master_cmd = [*common, "-MN", "-i", str(work / "user"), "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
                      "-o", "BatchMode=yes", "-o", "HostKeyAlias=p53.test", "-o", "StrictHostKeyChecking=yes",
                      "-o", "UserKnownHostsFile=" + str(work / "known_hosts"), "-o", "GlobalKnownHostsFile=none",
                      *options, endpoint]
        with (work / "master.log").open("wb") as log, child(master_cmd, stdin=sp.DEVNULL, stderr=log) as master:
            for _ in range(300):
                if Path(ctl).is_socket(): break
                assert master.poll() is None, (work / "master.log").read_text()
                time.sleep(.02)
            assert Path(ctl).is_socket(), "OpenSSH ControlMaster did not start"
            slave = [*common, "-nT", "-o", "ProxyCommand=false", endpoint]
            with child([*slave, "hotstone-stream"], stdout=sp.PIPE, stderr=sp.PIPE) as slow:
                blocked = until(lambda line: line.startswith("Window exhausted 0 offset=")
                                and int(line.split("=")[-1]) > 0)
                quick = sp.run([*slave, "hotstone-test"], check=False, capture_output=True, timeout=15)
                assert (quick.returncode, quick.stdout, quick.stderr) == (0, b"HotStone SSH test OK\r\n", b""), quick
                done = until(lambda line: line.startswith("Closed 1 exchanges="))
                assert int(done.split("=")[-1]) >= 2 and slow.poll() is None, (done, seen)
                denied = sp.run([*slave, "unlisted"], check=False, capture_output=True, timeout=10)
                assert denied.returncode == 255 and not denied.stdout, denied
                until(lambda line: line.startswith("Closed 2 exchanges="))
                assert not any(line.startswith("Exec 2 ") for line in seen), seen
                data, err = slow.communicate(timeout=30)
                assert slow.returncode == 23 and err == b"stream complete\n", (slow.returncode, err)
                expected = hashlib.sha256(PATTERN * 32768).digest()
                assert len(data) == 8388608 and hashlib.sha256(data).digest() == expected
            until(lambda line: line.startswith("Closed 0 exchanges="))
            sp.run([*common, "-O", "exit", endpoint], capture_output=True, check=True, timeout=5)
            master.wait(timeout=8)
            assert server.wait(timeout=8) == 0, seen
            print(f"P53 server: one OpenSSH ControlMaster, {blocked}, {done}, unlisted exec refused, short exit 0 before slow "
                  f"exit 23, verified {len(data)} bytes SHA256 {expected.hex()}", flush=True)


def main(args):
    with tempfile.TemporaryDirectory(prefix=".p53-", dir=Path.home()) as tmp:
        work = Path(tmp)
        for key in ("host", "user"):
            sp.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(work / key)], check=True)
        (work / "known_hosts").write_bytes(b"p53.test " + (work / "host.pub").read_bytes())
        print("P53 " + ("native Windows x64" if args.windows else "Linux x86-64"), flush=True)
        client_case(work, args)
        with host_identity(work, args.windows) as host_key:
            server_case(work, args, host_key)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--worker"]:
        client_worker(Path(sys.argv[2]), sys.argv[3], Path(sys.argv[4]))
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--windows", action="store_true")
        parser.add_argument("--client-library")
        parser.add_argument("--server-library")
        parser.add_argument("--driver")
        main(parser.parse_args())
