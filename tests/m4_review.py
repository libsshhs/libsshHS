"""Regression tests for the review of 1 December 2026.

Both roles run natively on Windows and Linux against asyncssh. --openssh adds the
cases with a private stdio sshd and the ssh client (Linux). Needs asyncssh.
"""

import argparse
import asyncio
import base64
import contextlib
import ctypes as C
import functools
import getpass
import hashlib
import io
import os
import runpy
import socket
import struct
import subprocess as sp
import sys
import tempfile
import threading
import time
from pathlib import Path

import asyncssh
from cryptography.hazmat.primitives import serialization as S
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
CLIENT_DRIVER = ROOT / "client/examples/hotstone-sk-client.py"
SERVER_DRIVER = ROOT / "server/examples/hotstone-testserver.py"
DRIVER = runpy.run_path(str(CLIENT_DRIVER))
Config, Policy, Event, Transport, KEY = (
    DRIVER[name] for name in ("Config", "Policy", "Event", "Transport", "KEY"))
OUT, ERR = bytes(range(256)) * 12288, bytes(reversed(range(256))) * 4096  # 3 MiB, 1 MiB
DONE, CHANGED_HOST, AUTH, CLOSED = 0, -6, -7, -9


def raw(key):
    return key.public_key().public_bytes(S.Encoding.Raw, S.PublicFormat.Raw)


def ssh_key(key):
    return asyncssh.import_private_key(
        key.private_bytes(S.Encoding.PEM, S.PrivateFormat.OpenSSH, S.NoEncryption()))


class Role:
    """One context of either role, driven over a blocking socket or pipe pair."""

    def __init__(self, lib, role, host, user, *, name="u", command=b"cmd", m2=True, channels=(),
                 hostname=None, ca=None, attempts=0):
        self.lib, self.role, self.sign_key = lib, role, host if role == "server" else user
        self.ctx = self.call("new")
        if m2:
            assert self.call("configure", C.byref(Policy(size=C.sizeof(Policy), attempts=attempts))) == 0
        if channels:
            names = (C.c_char_p * len(channels))(*channels)
            assert self.call("set_exec_channels", names, C.c_size_t(len(channels)), C.c_uint32(65536)) == 0
        known = int(ca is None)
        cfg = Config(C.sizeof(Config), name.encode(), command, KEY.from_buffer_copy(raw(host)),
                     KEY.from_buffer_copy(raw(user)), known)
        if ca is None:
            rc = self.call("start", C.byref(cfg))
        else:
            rc = self.call("start_host_certificate", C.byref(cfg), hostname, KEY.from_buffer_copy(raw(ca)))
        assert rc == 0
        self.stdout, self.stderr = hashlib.sha256(), hashlib.sha256()
        self.sizes = [0, 0]
        self.finished, self.kinds = {}, []
        self.exec_reply = None

    def call(self, name, *args):
        fn = getattr(self.lib, f"libsshHS_{self.role}_{name}")
        fn.restype = C.c_void_p if name == "new" else None if name == "free" else C.c_int32
        ctx = [] if name == "new" else [C.c_void_p(self.ctx)]
        return fn(*ctx, *args)

    def exchanges(self):
        info = Transport(size=C.sizeof(Transport))
        assert self.call("transport_info_v2", C.byref(info)) == 0
        return info.exchanges

    def drive(self, recv, send, ready=None):
        event = Event()
        while True:
            kind = self.call("next", C.byref(event))
            if kind <= 0:
                self.call("free")
                return kind, event.value
            self.kinds.append(kind)
            data = C.string_at(event.data, event.length) if event.data and kind != 1 else b""
            answer = b""
            try:
                if kind == 1:
                    answer = recv(min(event.length, 65536))
                    if not answer:
                        raise ConnectionError
                elif kind == 2:
                    send(data)
                elif kind == 3:
                    answer = self.sign_key.sign(data)
                elif kind == 5:
                    answer = self.exec_reply
                elif kind in (6, 7, 15, 16):
                    index = (kind - 6) % 9
                    (self.stderr if index else self.stdout).update(data)
                    self.sizes[index] += len(data)
                    if kind > 7:
                        answer = struct.pack(">I", len(data))
                elif kind == 9:
                    answer = b"\x01"
                elif kind == 17:
                    self.finished[event.value] = int.from_bytes(data, "big") if data else None
                elif kind == 18:
                    answer = b"\x01"
                elif kind == 8:
                    answer = b"\x01" if ready and ready() else b""
                elif kind != 4:
                    raise AssertionError(kind)
            except ConnectionError:
                assert self.call("stop", C.c_int32(CLOSED)) == 0
                continue
            assert self.call("reply", answer, C.c_size_t(len(answer))) == 0, (kind, len(answer))


def over_socket(role, sock):
    sock.settimeout(20)
    try:
        result = role.drive(sock.recv, sock.sendall)
        # Closing with unread input would reset the connection and drop a final DISCONNECT.
        with contextlib.suppress(OSError):
            sock.shutdown(socket.SHUT_WR)
            while sock.recv(65536):
                pass
        return result
    finally:
        sock.close()


@contextlib.contextmanager
def event_loop():
    loop = asyncio.new_event_loop()
    async def finish():
        # A refused rekey can leave the test peer asleep after the socket closes.
        pending = asyncio.all_tasks() - {asyncio.current_task()}
        for task in pending:
            task.cancel()
        results = await asyncio.gather(*pending, return_exceptions=True)
        for result in results:
            if isinstance(result, BaseException) and not isinstance(result, asyncio.CancelledError):
                raise result
        await loop.shutdown_asyncgens()
        await loop.shutdown_default_executor()

    thread = threading.Thread(target=loop.run_forever, daemon=True)
    thread.start()
    try:
        yield lambda coro: asyncio.run_coroutine_threadsafe(coro, loop).result(40)
    finally:
        try:
            asyncio.run_coroutine_threadsafe(finish(), loop).result(10)
        finally:
            loop.call_soon_threadsafe(loop.stop)
            thread.join(5)
            if thread.is_alive():
                raise RuntimeError("AsyncSSH test loop failed to stop") from None
            loop.close()


async def handler(process):
    command = process.command
    if command == "bulk":
        process.stdout.write(OUT)
        process.stderr.write(ERR)
        await process.stdout.drain()
        await process.stderr.drain()
        process.exit(7)
    elif command.startswith("signal "):
        process.exit_with_signal(command.split()[1])
    elif command == "unsolicited":
        conn = process.channel.get_connection()
        with contextlib.suppress(asyncssh.ChannelOpenError):
            await conn.create_connection(asyncssh.SSHTCPSession, "127.0.0.1", 9)
            process.exit(90)
            return
        reply = await conn._make_global_request(b"unknown@libsshhs.test")
        process.stdout.write(b"refused")
        process.exit(0 if reply[0] == asyncssh.constants.MSG_REQUEST_FAILURE else 91)
    elif command == "quiet":
        await asyncio.sleep(45)
        process.stdout.write(b"ok")
        process.exit(0)
    elif command == "rekey":
        conn = process.channel.get_connection()
        process.stdout.write(b"before")
        conn.libsshhs_swap()
        conn._send_kexinit()
        conn._kexinit_sent = True
        await asyncio.sleep(1)
        process.stdout.write(b"after")
        process.exit(0)


class Server(asyncssh.SSHServer):
    def __init__(self, allowed, swap=None):
        self.allowed, self.swap = allowed, swap

    def connection_made(self, conn):
        conn.libsshhs_swap = lambda: self.swap and self.swap(conn)

    def begin_auth(self, _username):
        return True

    def public_key_auth_supported(self):
        return True

    def validate_public_key(self, _username, key):
        return key == self.allowed


def against_asyncssh_server(lib, command, *, m2=True, mux=False, certificates=None):
    host, user, other, ca = (Ed25519PrivateKey.generate() for _ in range(4))
    keys, swap = [ssh_key(host)], None
    extra = {}
    if certificates:
        def certified(key):
            pair = ssh_key(key)
            cert = ssh_key(ca).generate_host_certificate(pair, "review", principals=["review.test"])
            return pair, cert
        keys = [certified(host)]
        if certificates == "swap":
            replacement = asyncssh.load_keypairs([certified(other)])

            def swap(conn):
                for pair in replacement:
                    for algorithm in pair.host_key_algorithms:
                        if algorithm in conn._server_host_keys:
                            conn._server_host_keys[algorithm] = pair
        extra = {"hostname": b"review.test", "ca": ca}
    with event_loop() as call:
        async def start():
            return await asyncssh.create_server(
                lambda: Server(ssh_key(user).convert_to_public(), swap), "127.0.0.1", 0,
                server_host_keys=keys, process_factory=handler, encoding=None)
        listener = call(start())
        role = Role(lib, "client", host, user, command=command, m2=m2,
                    channels=(command,) if mux else (), **extra)
        port = listener.sockets[0].getsockname()[1]
        result = over_socket(role, socket.create_connection(("127.0.0.1", port)))
        call(close(listener))
    return role, result


async def close(listener):
    listener.close()
    await listener.wait_closed()


def against_asyncssh_client(lib, talk, *, allowed=True, mux=False):
    host, user, stranger = (Ed25519PrivateKey.generate() for _ in range(3))
    role = Role(lib, "server", host, user, channels=(b"cmd",) if mux else ())
    role.exec_reply = struct.pack(">II", 5, 3) + b"out" + struct.pack(">I", 0)
    seen = {}
    with socket.create_server(("127.0.0.1", 0)) as listener, event_loop() as call:
        port = listener.getsockname()[1]

        async def connect():
            key = ssh_key(user if allowed else stranger)
            try:
                async with asyncssh.connect("127.0.0.1", port, username="u", client_keys=[key],
                                            known_hosts=None, agent_path=None, config=None) as conn:
                    seen["result"] = await talk(conn)
            except (asyncssh.Error, OSError) as exc:
                seen["error"] = exc
        future = threading.Thread(target=lambda: call(connect()), daemon=True)
        future.start()
        conn, _ = listener.accept()
        result = over_socket(role, conn)
        future.join(20)
    return role, result, seen


def asyncssh_cases(client, server):
    for m2 in (False, True):
        role, result = against_asyncssh_server(client, b"bulk", m2=m2)
        assert result == (DONE, 7) and role.sizes == [len(OUT), len(ERR)], (m2, result, role.sizes)
        assert role.stdout.digest() == hashlib.sha256(OUT).digest()
        assert role.stderr.digest() == hashlib.sha256(ERR).digest()
        print(f"B1 asyncssh {'M2' if m2 else 'M1'} single exec: 3 MiB + 1 MiB, exit 7", flush=True)
    for name, value in (("TERM", 143), ("KILL", 137), ("HUP", 129), ("LOCAL@example", 255)):
        command = b"signal " + name.encode()
        _, result = against_asyncssh_server(client, command)
        assert result == (DONE, value), (name, result)
        role, result = against_asyncssh_server(client, command, mux=True)
        assert result == (DONE, 0) and role.finished == {0: value}, (name, result, role.finished)
    print("W5 asyncssh exit-signal: 143, 137, 129, unknown 255 on both client paths", flush=True)
    for mux in (False, True):
        role, result = against_asyncssh_server(client, b"unsolicited", mux=mux)
        assert result == (DONE, 0) and role.sizes[0] == 7, (mux, result, role.sizes)
        assert not mux or role.finished == {0: 0}, role.finished
    print("W6 server-opened channel and global request refused, command completed", flush=True)
    role, result = against_asyncssh_server(client, b"rekey", certificates="same")
    assert result == (DONE, 0) and role.kinds.count(9) == 1, (result, role.kinds.count(9))
    role, result = against_asyncssh_server(client, b"rekey", certificates="swap")
    assert result[0] == CHANGED_HOST and role.kinds.count(9) == 1, result
    print("W10 rekey: same certificate accepted once, another CA-signed key CHANGED_HOST", flush=True)

    async def with_input(conn):
        return await conn.run("cmd", input="x", timeout=10)
    _, result, seen = against_asyncssh_client(server, with_input)
    got = seen.get("result")
    assert result == (DONE, 5) and (got.exit_status, got.stdout) == (5, "out"), (result, seen)
    print("F2 single-exec server completes although the client offers stdin", flush=True)

    async def nothing(_conn):
        return None
    _, result, _ = against_asyncssh_client(server, nothing, mux=True)
    assert result[0] == CLOSED, result
    print("F3 mux server without any session: CLOSED", flush=True)
    _, result, seen = against_asyncssh_client(server, nothing, allowed=False)
    assert result[0] in (AUTH, CLOSED) and isinstance(seen["error"], asyncssh.Error), (result, seen)
    host, user = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    strangers = [ssh_key(Ed25519PrivateKey.generate()) for _ in range(16)]
    role = Role(server, "server", host, user)
    seen = {}
    with socket.create_server(("127.0.0.1", 0)) as listener, event_loop() as call:
        async def connect():
            try:
                await asyncssh.connect("127.0.0.1", listener.getsockname()[1], username="u",
                                       client_keys=strangers, known_hosts=None, agent_path=None, config=None)
            except (asyncssh.Error, OSError) as exc:
                seen["error"] = exc
        thread = threading.Thread(target=lambda: call(connect()), daemon=True)
        thread.start()
        conn, _ = listener.accept()
        result = over_socket(role, conn)
        thread.join(20)
    assert result[0] == AUTH and seen["error"].code == 14, (result, seen)
    print("W9 exhausted authentication: DISCONNECT reason 14", flush=True)


def openssh_cases(client, args):
    user_name = getpass.getuser()
    with tempfile.TemporaryDirectory(prefix=".review-", dir=Path.home()) as tmp:
        work = Path(tmp)
        for key in ("host", "user", "stranger"):
            sp.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(work / key)], check=True)
        load = {k: S.load_ssh_private_key((work / k).read_bytes(), None) for k in ("host", "user")}
        conf = work / "sshd_config"
        conf.write_text(f"HostKey {work}/host\nAuthorizedKeysFile {work}/user.pub\nAllowUsers {user_name}\n"
                        "AuthenticationMethods publickey\nHostKeyAlgorithms ssh-ed25519\n"
                        "DisableForwarding yes\nPermitTTY no\nPermitUserRC no\n")
        bulk = ("python3 -c 'import sys; b=bytes(range(256)); sys.stdout.buffer.write(b*12288); "
                "sys.stdout.flush(); sys.stderr.buffer.write(b[::-1]*4096); sys.exit(9)'")

        def run(command, *, m2=True, mux=False):
            with (work / "sshd.log").open("wb") as log, sp.Popen(
                    [args.sshd, "-i", "-e", "-f", str(conf)], stdin=sp.PIPE, stdout=sp.PIPE, stderr=log) as daemon:
                role = Role(client, "client", load["host"], load["user"], name=user_name,
                            command=command.encode(), m2=m2, channels=(command.encode(),) if mux else ())

                def send(data):
                    daemon.stdin.write(data)
                    daemon.stdin.flush()
                result = role.drive(daemon.stdout.read1, send)
                daemon.stdin.close()
                daemon.stdout.close()
            return role, result

        for m2 in (False, True):
            role, result = run(bulk, m2=m2)
            assert result == (DONE, 9) and role.sizes == [len(OUT), len(ERR)], (result, role.sizes)
            assert role.stdout.digest() == hashlib.sha256(OUT).digest()
            assert role.stderr.digest() == hashlib.sha256(ERR).digest()
            print(f"B1 sshd {'M2' if m2 else 'M1'} single exec: 3 MiB + 1 MiB, exit 9", flush=True)
        for mux in (False, True):
            role, result = run("kill -TERM $$", mux=mux)
            assert (role.finished if mux else result) == ({0: 143} if mux else (DONE, 143)), (result, role.finished)
        print("W5 sshd kill -TERM: 143 on both client paths", flush=True)
        _, result = run("sleep 1; exit 3")
        assert result == (DONE, 3)
        last_attempt(work, load, args)
        testserver_cases(work, args)


def last_attempt(work, load, args):
    role = Role(C.CDLL(str(args.server)), "server", load["host"], load["user"], attempts=1)
    with (
        socket.create_server(("127.0.0.1", 0)) as listener,
        sp.Popen(["ssh", "-F", "none", "-p", str(listener.getsockname()[1]), "-o", "BatchMode=yes",
                  "-o", "IdentityAgent=none", "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=no",
                  "-o", "UserKnownHostsFile=/dev/null", "-i", str(work / "stranger"), "u@127.0.0.1", "cmd"],
                 stdin=sp.DEVNULL, stderr=sp.PIPE) as ssh,
    ):
        conn, _ = listener.accept()
        result = over_socket(role, conn)
        text = ssh.communicate(timeout=15)[1]
    assert result[0] == AUTH and b"No more authentication methods" in text, (result, text)
    print("W9 ssh reports: No more authentication methods available", flush=True)


def testserver_cases(work, args):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = str(s.getsockname()[1])
    (work / "known_hosts").write_bytes(b"review.test " + (work / "host.pub").read_bytes())
    ssh = ["ssh", "-F", "none", "-p", port, "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "BatchMode=yes",
           "-o", "HostKeyAlias=review.test", "-o", "UserKnownHostsFile=" + str(work / "known_hosts"),
           "-o", "GlobalKnownHostsFile=none", "-i", str(work / "user"), "hotstone@127.0.0.1"]

    @contextlib.contextmanager
    def serving(*options):
        log = (work / "server.log").open("w+")
        with log, sp.Popen([sys.executable, "-B", str(SERVER_DRIVER), "--library", str(args.server),
                            "--public-key", str(work / "user.pub"), "--host-key", str(work / "host"),
                            "--port", port, *options], stdout=log, stderr=sp.STDOUT) as proc:
            def text():
                return (work / "server.log").read_text()
            try:
                deadline = time.monotonic() + 10
                while "Listening" not in text():
                    assert proc.poll() is None and time.monotonic() < deadline, text()
                    time.sleep(0.02)
                yield proc, text
            finally:
                if proc.poll() is None:
                    proc.terminate()

    success = "Authenticated exec test completed."
    with serving() as (proc, text):
        done = sp.run([*ssh, "hotstone-test"], input=b"x\n", capture_output=True, timeout=15, check=False)
        assert (done.returncode, done.stdout.strip()) == (0, b"HotStone SSH test OK"), (done, text())
        assert proc.wait(timeout=5) == 0 and success in text()
    print("F2 echo x | ssh: output and exit 0", flush=True)
    with serving("--parallel-exec") as (proc, text):
        # (a) Authenticate and leave without a command.
        with sp.Popen([*ssh[:-1], "-N", ssh[-1]], stdin=sp.DEVNULL, stderr=sp.PIPE) as idle:
            time.sleep(1.5)
            idle.terminate()
            idle.wait(timeout=5)
        # (b) Only refused commands.
        refused = sp.run([*ssh, "unlisted"], stdin=sp.DEVNULL, capture_output=True, timeout=15, check=False)
        assert refused.returncode != 0
        time.sleep(0.5)
        assert proc.poll() is None and success not in text() and text().count("Session ended") == 2, text()
        # (c) The listener then still completes a real command.
        done = sp.run([*ssh, "hotstone-test"], stdin=sp.DEVNULL, capture_output=True, timeout=15, check=False)
        assert done.returncode == 0 and proc.wait(timeout=5) == 0 and success in text(), (done, text())
    print("F3 testserver: no success without a completed command", flush=True)
    with serving() as (_proc, _text):
        bad = [a if a != str(work / "user") else str(work / "stranger") for a in ssh]
        denied = sp.run([*bad, "hotstone-test"], capture_output=True, timeout=15, check=False, stdin=sp.DEVNULL)
        assert denied.returncode == 255 and b"Permission denied" in denied.stderr, denied
    print("W9 ssh with one wrong key: Permission denied", flush=True)


def silent_command(library):
    """W12: the packaged example client outlives a command that is silent for 45 s."""
    module = DRIVER["main"].__globals__
    host, user = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    field, algorithm, app = DRIVER["field"], DRIVER["SK"], b"ssh:review"
    blob = field(algorithm) + field(raw(user)) + field(app)
    line = algorithm + b" " + base64.b64encode(blob) + b"\n"

    def sign(_identity, message):
        tail = b"\x01" + bytes(4)
        signature = user.sign(hashlib.sha256(app).digest() + tail + hashlib.sha256(message).digest())
        return field(algorithm) + field(signature) + tail

    output = io.BytesIO()
    original = module["run_client"]
    module["run_client"] = functools.partial(original, signer=sign, stdout=output)
    with tempfile.TemporaryDirectory(prefix="review-") as tmp, event_loop() as call:
        work = Path(tmp)
        (work / "sk.pub").write_bytes(line)
        (work / "host.pub").write_bytes(host.public_key().public_bytes(
            S.Encoding.OpenSSH, S.PublicFormat.OpenSSH) + b"\n")

        async def start():
            return await asyncssh.create_server(
                lambda: Server(asyncssh.import_public_key(line)), "127.0.0.1", 0,
                server_host_keys=[ssh_key(host)], process_factory=handler, encoding=None)
        listener = call(start())
        argv, began = sys.argv, time.monotonic()
        sys.argv = ["hotstone-sk-client", "--library", str(library), "--public-key", str(work / "sk.pub"),
                    "--host-key", str(work / "host.pub"), "--user", "u", "--port",
                    str(listener.sockets[0].getsockname()[1]), "127.0.0.1", "quiet"]
        try:
            status = DRIVER["main"]()
        finally:
            sys.argv = argv
            module["run_client"] = original
        call(close(listener))
    assert (status, output.getvalue()) == (0, b"ok") and time.monotonic() - began >= 45, (status, output)
    print("W12 example client: 45 s without output, then ok and exit 0", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--client", type=Path, required=True, help="client DLL or shared library")
    parser.add_argument("--server", type=Path, required=True, help="server DLL or shared library")
    parser.add_argument("--openssh", action="store_true")
    parser.add_argument("--slow", action="store_true", help="include the 45 second W12 case")
    parser.add_argument("--sshd", default="/usr/sbin/sshd")
    args = parser.parse_args()
    args.client, args.server = args.client.resolve(strict=True), args.server.resolve(strict=True)
    client, server = C.CDLL(str(args.client)), C.CDLL(str(args.server))
    print(f"{os.name} asyncssh {asyncssh.__version__}", flush=True)
    asyncssh_cases(client, server)
    if args.openssh:
        openssh_cases(client, args)
    if args.slow:
        silent_command(args.client)


if __name__ == "__main__":
    main()
