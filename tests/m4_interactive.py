"""P15/P16/P17: application-owned sessions against private OpenSSH processes."""
import argparse
import contextlib
import ctypes as C
import getpass
import os
import runpy
import select
import shlex
import shutil
import signal
import socket
import struct
import subprocess as sp
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from m3_host_identity import listening
from m4_parallel_exec import ROOT, child, host_identity, sdk, winpath

PAYLOAD = bytes(range(251)) * 217


def completion_cases(work, app, client_library, key, host_public):
    """The peer may explicitly report zero, report a signal, or close without status."""
    from cryptography.hazmat.primitives import serialization
    win = os.name == "nt"
    server = sdk("server", win)
    entry = server / ("bin" if win else "beispiel") / "hotstone-testserver.py"
    driver = runpy.run_path(str(entry))
    lib = driver["load_api"](server / ("bin/sshhs_server.dll" if win else "lib/libsshhs_server.so"))
    lib.libsshHS_server_set_session_handler.argtypes = [C.c_void_p, C.c_uint32]
    signal_body = b"\0\0\0\x04TERM\0\0\0\0\x04test\0\0\0\x02en"
    host = serialization.load_ssh_private_key((work / "host").read_bytes(), password=None)
    services = [b"zero", b"signal", b"no-status"]
    def serve(conn):
        half_closed = set()
        with driver["session_context"](lib, host.public_key(), key.public_key(), False, None, 0,
                                       None, False, interactive=True) as (ctx, _):
            event = driver["Event"]()
            closed = set()
            while len(closed) < len(services):
                kind = lib.libsshHS_server_next(ctx, C.byref(event))
                assert kind > 0, kind
                reply = b""
                if kind == 1:
                    reply = conn.recv(event.length)
                    assert reply
                elif kind == 2:
                    conn.sendall(C.string_at(event.data, event.length))
                elif kind == 3:
                    reply = host.sign(C.string_at(event.data, event.length))
                elif kind == 18:
                    if select.select([conn], [], [], 5 if event.value else 0)[0]:
                        reply = b"\x01"
                elif kind == 33:
                    assert C.string_at(event.data, event.length) == b"\x02" + services[event.value]
                    reply = b"\x01"
                elif kind == 14:
                    if event.value not in half_closed:
                        half_closed.add(event.value)
                        reply = b"\x05"
                    else:
                        reply = (b"\x00" + bytes(4), b"\x03" + signal_body, b"\x04")[event.value]
                elif kind == 17:
                    closed.add(event.value)
                assert lib.libsshHS_server_reply(ctx, reply, len(reply)) == 0
    events = [[], [], []]
    def handle(kind, ident, data):
        if kind == 38:
            return b"\x01"
        if kind in (17, 35, 36, 37):
            events[ident].append((kind, data))
        return b""
    with ThreadPoolExecutor(max_workers=1) as pool, contextlib.ExitStack() as stack:
        left, right = socket.socketpair()
        stack.enter_context(left)
        stack.enter_context(right)
        left.settimeout(8)
        right.settimeout(8)
        peer = pool.submit(serve, right)
        app["drive"](client_library, "hotstone", host_public, key, [app["Request"](service=2, argument=s) for s in services],
                     left.recv, left.sendall, handle)
        peer.result(timeout=8)
    assert events == [[(35, b""), (36, bytes(4)), (17, bytes(4))],
                      [(35, b""), (37, signal_body), (17, struct.pack(">I", 143))],
                      [(35, b""), (17, b"")]], events


def client_worker(work, user, library, example):
    if os.name == "nt":
        sys.path.insert(0, str(ROOT / "build/m3/python"))
    from cryptography.hazmat.primitives import serialization
    app = runpy.run_path(str(example))
    req = app["Request"]
    requests = [req(service=1, terminal=b"xterm", columns=80, rows=24, modes=b"\x35\0\0\0\0\0", modes_length=6),
                req(service=3, argument=b"hs-echo"), req(service=2, argument=b"signal"),
                req(service=2, argument=b"ordinary"), req(service=3, argument=b"unregistered")]
    key = serialization.load_ssh_private_key((work / "user").read_bytes(), password=None)
    host = app["api"]["read_public"](work / "host.pub", b"ssh-ed25519")[1]
    streams = [bytearray() for _ in requests]
    errors = [bytearray() for _ in requests]
    finished, outcomes, denied, sent_eof, peer_eof = {}, {}, {}, set(), set()
    sent = 0
    resized = False
    shell_input = False
    released = False

    def handle(kind, ident, data):
        nonlocal sent, resized, shell_input, released
        if kind in (17, 35, 36, 37, 39, 40) or kind in (15, 16) and ident != 1:
            print("channel", ident, "event", kind, repr(data[:100]), file=sys.stderr, flush=True)
        if kind in (15, 16):
            (streams if kind == 15 else errors)[ident].extend(data)
            if ident == 1 and not released:
                assert len(streams[1]) <= 4096
                return b""
            return struct.pack(">I", len(data)) if data else b""
        if kind == 35:
            assert ident not in peer_eof
            peer_eof.add(ident)
        if kind in (36, 37):
            assert ident not in outcomes
            outcomes[ident] = (kind, data)
        if kind == 17:
            assert ident not in finished
            finished[ident] = int.from_bytes(data, "big") if data else None
        if kind == 40:
            denied[ident] = data
        if kind == 38:
            active = {i: (capacity, held) for i, capacity, held in struct.iter_unpack(">III", data)}
            if 1 in active:
                capacity, held = active[1]
                if capacity and sent < len(PAYLOAD):
                    piece = PAYLOAD[sent:sent + capacity]
                    sent += len(piece)
                    return struct.pack(">BI", 2, 1) + piece
                if sent == len(PAYLOAD) and 1 not in sent_eof:
                    sent_eof.add(1)
                    return struct.pack(">BI", 3, 1)
                if 0 in finished and held:
                    assert held == 4096
                    released = True
                    return struct.pack(">BII", 5, 1, held)
            if 0 in active and len(streams[1]) == 4096 and b"PTY 80x24 echo=0" in streams[0]:
                if not resized:
                    resized = True
                    return struct.pack(">B5I", 4, 0, 101, 37, 0, 0)
                if not shell_input and active[0][0] >= 6:
                    shell_input = True
                    return struct.pack(">BI", 2, 0) + b"hello\n"
            return b"\x01"
        return b""

    def write(data):
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()
    app["drive"](library, user, host, key, requests, lambda n: os.read(sys.stdin.fileno(), n), write, handle, 4096)
    assert resized and shell_input and released and streams[1] == PAYLOAD
    assert b"RESIZED 101x37 hello" in streams[0] and streams[3] == b"out" and errors[3] == b"err"
    assert finished == {0: 23, 1: 0, 2: 143, 3: 0, 4: None}, finished
    assert outcomes[2][0] == 37 and outcomes[2][1].startswith(b"\0\0\0\x04TERM")
    assert outcomes[3] == (36, bytes(4)) and 4 not in outcomes and denied == {4: b"subsystem"}
    assert {0, 1, 2, 3} <= peer_eof
    completion_cases(work, app, library, key, host)


def reference_client(work, windows):
    user = getpass.getuser()
    handler = work / "command.py"
    handler.write_text(
        "import os, signal, sys, termios\n"
        "command=os.environ.get('SSH_ORIGINAL_COMMAND', '')\n"
        "if not command:\n"
        " cols,rows=os.get_terminal_size(0)\n"
        " print(f'PTY {cols}x{rows} echo={int(bool(termios.tcgetattr(0)[3] & termios.ECHO))}', flush=True)\n"
        " line=input(); cols,rows=os.get_terminal_size(0)\n"
        " print(f'RESIZED {cols}x{rows} {line}', flush=True); sys.exit(23)\n"
        "if command=='signal': os.kill(os.getpid(),signal.SIGTERM)\n"
        "elif command=='ordinary': sys.stdout.write('out'); sys.stderr.write('err')\n"
        "else: sys.stdout.buffer.write(sys.stdin.buffer.read())\n")
    conf = work / "sshd_config"
    conf.write_text(f"HostKey {work}/host\nAuthorizedKeysFile {work}/user.pub\nAllowUsers {user}\n"
                    "AuthenticationMethods publickey\nPermitRootLogin no\nPermitUserRC no\nDisableForwarding yes\n"
                    "PermitTTY yes\nPrintMotd no\nPrintLastLog no\nLogLevel VERBOSE\nSubsystem hs-echo /bin/cat\n"
                    f"ForceCommand exec /usr/bin/python3 -B {handler}\n")
    sdkdir = sdk("client", windows)
    library = sdkdir / ("bin/sshhs_client.dll" if windows else "lib/libsshhs_client.so")
    path = winpath if windows else str
    cmd = ["python.exe" if windows else sys.executable, "-B", path(Path(__file__).resolve()), "--worker",
           path(work), user, path(library), path(sdkdir / "beispiel/hotstone-session.py")]
    with (work / "sshd.log").open("wb") as log, child(
        ["/usr/sbin/sshd", "-i", "-e", "-f", str(conf)], stdin=sp.PIPE, stdout=sp.PIPE, stderr=log
    ) as daemon:
        try:
            p = sp.run(cmd, stdin=daemon.stdout, stdout=daemon.stdin, stderr=sp.PIPE, timeout=18, check=False)
        except sp.TimeoutExpired as exc:
            raise AssertionError((exc.stderr, (work / "sshd.log").read_text())) from exc
        assert p.returncode == 0, (p.stderr, (work / "sshd.log").read_text())
    print(f"P15/P16/P17 client: OpenSSH PTY 80x24 -> 101x37, shell stdin, TERM, exit 0/23, "
          f"denied subsystem, separate stderr and {len(PAYLOAD)} binary bytes with 4096 credit; "
          "embedded peers also distinguished EOF, exit 0, detailed TERM and close without status", flush=True)


def pty_shell(command, work):
    import fcntl
    import pty
    import termios
    master, slave = pty.openpty()
    try:
        def resize(cols, rows):
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
        resize(80, 24)
        with child(command, cwd=work, stdin=slave, stdout=slave, stderr=sp.PIPE,
                   env={**os.environ, "TERM": "xterm"}) as ssh:
            def expect(needle):
                seen = bytearray()
                deadline = time.monotonic() + 10
                while needle not in seen:
                    if ssh.poll() is not None:
                        raise AssertionError((ssh.returncode, bytes(seen), ssh.stderr.read()))
                    assert time.monotonic() < deadline, (needle, bytes(seen))
                    if select.select([master], [], [], .05)[0]:
                        seen.extend(os.read(master, 8192))
            expect(b"> ")
            os.write(master, b"size\r")
            expect(b"80x24")
            resize(101, 37)
            os.kill(ssh.pid, signal.SIGWINCH)
            # A resize is asynchronous in OpenSSH. Observe the application-side result.
            for _ in range(10):
                time.sleep(.025)
                os.write(master, b"size\r")
                if select.select([master], [], [], 1)[0] and b"101x37" in os.read(master, 8192):
                    break
            else:
                raise AssertionError("OpenSSH did not deliver the PTY resize")
            os.write(master, b"exit\r")
            assert ssh.wait(timeout=8) == 0
    finally:
        os.close(slave)
        os.close(master)


def parallel_server(base, address, work):
    control = work / "control"
    with child([*base, "-MN", "-S", str(control), address], cwd=work, stderr=sp.PIPE) as master:
        deadline = time.monotonic() + 6
        while not control.is_socket():
            assert master.poll() is None and time.monotonic() < deadline
            time.sleep(.025)
        multiplex = ["ssh", "-F", "none", "-e", "none", "-S", str(control), "-o", "ProxyCommand=false"]
        data = bytes(range(256)) * 16384
        with tempfile.TemporaryFile() as source:
            source.write(data)
            source.seek(0)
            with child([*multiplex, "-T", "-s", address, "hotstone-echo"], cwd=work,
                       stdin=source, stdout=sp.PIPE, stderr=sp.PIPE) as slow:
                assert select.select([slow.stdout], [], [], 8)[0] and slow.poll() is None
                pty_shell([*multiplex, "-tt", address], work)
                assert slow.poll() is None
                echoed, error = slow.communicate(timeout=25)
                assert slow.returncode == 0 and echoed == data, (slow.returncode, len(echoed), error)
        sp.run([*multiplex, "-O", "exit", address], capture_output=True, check=True, timeout=6)
        master.wait(timeout=6)


def reference_server(work, windows):
    path = winpath if windows else str
    python = "python.exe" if windows else sys.executable
    directory = sdk("server", windows)
    driver = directory / ("bin" if windows else "beispiel") / "hotstone-testserver.py"
    library = directory / ("bin/sshhs_server.dll" if windows else "lib/libsshhs_server.so")
    port = sp.check_output([python, "-c", "import socket; s=socket.socket(); s.bind(('127.0.0.1',0)); print(s.getsockname()[1])"],
                           text=True).strip()
    base = ["ssh", "-F", "none", "-e", "none", "-p", port, "-i", str(work / "user"), "-o", "BatchMode=yes",
            "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "StrictHostKeyChecking=yes",
            "-o", "HostKeyAlias=interactive.test", "-o", "UserKnownHostsFile=" + str(work / "known_hosts"),
            "-o", "GlobalKnownHostsFile=none"]
    if windows:
        plink = shutil.which("plink.exe") or "/mnt/c/Program Files/PuTTY/plink.exe"
        base += ["-o", "ProxyCommand=" + shlex.quote(plink) + " -batch -raw -P %p 127.0.0.1"]
    address = "hotstone@127.0.0.1"
    with host_identity(work, windows) as host:
        server = [python, "-B", path(driver), "--library", path(library), "--interactive", "--host-key",
                  path(host), "--port", port]
        pinned = [*server, "--public-key", path(work / "user.pub")]
        with listening(pinned, work):
            parallel_server(base, address, work)
        client = sdk("client", windows)
        example = [python, "-B", path(client / "beispiel/hotstone-session.py"), "--library",
                   path(client / ("bin/sshhs_client.dll" if windows else "lib/libsshhs_client.so")),
                   "--user", "hotstone", "--identity", path(work / "user"), "--host-key",
                   path(work / "host.pub"), "--port", port]
        with listening(pinned, work):
            echoed = sp.run([*example, "--no-pty", "--subsystem", "hotstone-echo", "127.0.0.1"],
                            input=PAYLOAD, capture_output=True, timeout=15, check=False)
            assert (echoed.returncode, echoed.stdout) == (0, PAYLOAD), (echoed.returncode, echoed.stderr)
        with listening(pinned, work):
            if windows:
                helper = winpath(Path(__file__).with_name("windows_session_console.py").resolve())
                sp.run([python, "-B", helper, *example[2:], "--pty", "127.0.0.1"], check=True, timeout=30)
            else:
                pty_shell([*example, "--pty", "127.0.0.1"], work)
        with listening(pinned, work):
            echo = sp.run([*base, "-T", "-s", address, "hotstone-echo"], input=PAYLOAD,
                          capture_output=True, timeout=15, check=False)
            assert (echo.returncode, echo.stdout) == (0, PAYLOAD), (echo.returncode, echo.stderr)
        with listening(pinned, work):
            bad = sp.run([*base, "-T", "-s", address, "unregistered"], capture_output=True, timeout=8, check=False)
            assert bad.returncode == 255 and b"subsystem request failed" in bad.stderr, bad

        ca_server = [*server, "--user-ca", path(work / "ca.pub")]
        for signed, account in ((False, True), (True, False), (True, True)):
            sp.run(["ssh-keygen", "-q", "-s", str(work / "ca"), "-I", "pty-test", "-n", "hotstone",
                    "-O", "clear", *(["-O", "permit-pty"] if signed else []), str(work / "user.pub")], check=True)
            with listening([*ca_server, *(["--account-permit-pty"] if account else [])], work):
                if account and signed:
                    pty_shell([*base, "-tt", address], work)
                else:
                    p = sp.run([*base, "-tt", address], input=b"exit\n", capture_output=True, timeout=8,
                               env={**os.environ, "TERM": "xterm"}, check=False)
                    assert p.returncode == 255 and b"PTY allocation request failed" in p.stderr, p
        sp.run(["ssh-keygen", "-q", "-s", str(work / "ca"), "-I", "force-test", "-n", "hotstone",
                "-O", "force-command=hotstone-test", str(work / "user.pub")], check=True)
        with listening(ca_server, work):
            forced = sp.run([*base, "-T", address], input=b"", capture_output=True, timeout=8, check=False)
            assert forced.returncode == 0 and forced.stdout == b"HotStone SSH test OK\r\n", forced
    print("P16/P17 server: OpenSSH shell and resize while 4 MiB echo channel paused, exact binary output, "
          "denied subsystem, certificate/account PTY permissions and forced command passed. "
          "Both shipped Python examples passed shell and binary subsystem together.", flush=True)


def main(windows):
    if windows:
        os.environ["PYTHONPATH"] = str(ROOT / "build/m3/python")
        os.environ["WSLENV"] = "PYTHONPATH/p:" + os.environ.get("WSLENV", "")
    with tempfile.TemporaryDirectory(prefix=".hs-interactive-", dir=Path.home()) as tmp:
        work = Path(tmp)
        for name in ("host", "user", "ca"):
            sp.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(work / name)], check=True)
        (work / "known_hosts").write_bytes(b"interactive.test " + (work / "host.pub").read_bytes())
        reference_client(work, windows)
        reference_server(work, windows)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--worker"]:
        client_worker(Path(sys.argv[2]), sys.argv[3], Path(sys.argv[4]), Path(sys.argv[5]))
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--windows", action="store_true", help="test native Windows SDKs from WSL")
        main(parser.parse_args().windows)
