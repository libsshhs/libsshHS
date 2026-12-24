"""Black-box Windows DLL tests against disposable loopback OpenSSH + pam_unix."""
import argparse
from collections import deque
import base64
import contextlib
import ctypes as c
from pathlib import Path
import secrets
import socket
import struct
import subprocess
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from abi_surface import ROOT, declarations


class Config(c.Structure):
    _fields_ = [
        ("size", c.c_size_t), ("user", c.c_char_p), ("command", c.c_char_p),
        ("host_key", c.c_ubyte * 32), ("user_key", c.c_ubyte * 32), ("host_known", c.c_uint32),
    ]


class Shell(c.Structure):
    _fields_ = [
        ("size", c.c_size_t), ("service", c.c_uint32), ("arg", c.c_char_p), ("term", c.c_char_p),
        ("columns", c.c_uint32), ("rows", c.c_uint32), ("width", c.c_uint32), ("height", c.c_uint32),
        ("modes", c.c_void_p), ("length", c.c_size_t),
    ]


class Event(c.Structure):
    _fields_ = [("data", c.c_void_p), ("length", c.c_size_t), ("value", c.c_uint32)]


@contextlib.contextmanager
def peer(args, password, identity, extra=None):
    cmd = ["wsl.exe", "-d", args.distro, "-u", "root", "--", "unshare", "--mount", "--pid",
           "--fork", "--mount-proc", "--kill-child", "--propagation", "private",
           "/bin/bash", "tests/windows_auth_peer.sh", args.image]
    if extra:
        cmd.append("interop")
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, cwd=ROOT) as p:
        try:
            public = identity.public_key().public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH)
            p.stdin.write(password + b"\n" + public + b"\n")
            if extra:
                p.stdin.write(extra[0] + b"\n" + extra[1] + b"\n")
            p.stdin.flush()
            version = p.stdout.readline().decode().strip()
            assert version.startswith("OpenSSH_"), version
            print(version, flush=True)
            ports = dict(zip(("pw", "ki", "key", "both", "sftp"),
                             map(int, p.stdout.readline().split()), strict=True))
            host, ca = [base64.b64decode(p.stdout.readline().split()[1])[-32:] for _ in range(2)]
            if extra:
                rsa_host = base64.b64decode(p.stdout.readline().split()[1])
                ports.update(zip(("only256", "tunnel", "ipv4", "ipv6"),
                                 map(int, p.stdout.readline().split()), strict=True))
                yield ports, host, rsa_host
            else:
                yield ports, host, ca
            p.stdin.write(b"pass\n")
            p.stdin.flush()
        finally:
            p.stdin.close()
            assert p.wait(timeout=12) == 0


class Suite:
    def __init__(self, path, header):
        self.lib = c.CDLL(str(path.resolve(strict=True)))
        for symbol, (result, params) in declarations(header.read_text(encoding="utf-8")).items():
            if symbol.startswith("libsshHS_client_"):
                fn = getattr(self.lib, symbol)
                fn.argtypes, fn.restype = params, result
                setattr(self, symbol.removeprefix("libsshHS_client_"), fn)
        self.password = secrets.token_urlsafe(27).encode()
        self.identity = Ed25519PrivateKey.generate()
        self.public = self.identity.public_key().public_bytes_raw()
        self.total = 0

    @contextlib.contextmanager
    def context(self):
        ctx = self.new()
        assert ctx
        try:
            yield ctx
        finally:
            self.free(ctx)

    def passed(self, name):
        self.total += 1
        print(f"WA-{self.total:02d} PASS {name}", flush=True)

    def policy(self):
        assert self.set_auth_method(None, 1) == -1
        with self.context() as ctx:
            config = Config(c.sizeof(Config), b"sshhstest", b"id -un")
            assert self.start(ctx, c.byref(config)) == -1
            assert self.set_auth_method(ctx, 3) == -1
            assert self.set_auth_method(ctx, 1) == 0
            assert self.set_security_key(ctx, b"ssh:test", 8, 1) == -1
            config.user_key[:] = self.public
            assert self.start(ctx, c.byref(config)) == -1
            assert self.set_auth_method(ctx, 0) == 0
            assert self.set_security_key(ctx, b"ssh:test", 8, 1) == 0
            assert self.set_auth_method(ctx, 2) == -1
        self.passed("no implicit password, mixed key modes rejected in both orders")

    def hotstone(self, path, header):
        """Pair the new DLL in memory with an existing, unmodified server DLL."""
        server = c.CDLL(str(path.resolve(strict=True)))
        for symbol, (result, params) in declarations(header.read_text(encoding="utf-8")).items():
            if symbol.startswith("libsshHS_server_"):
                fn = getattr(server, symbol)
                fn.argtypes, fn.restype = params, result
        host = Ed25519PrivateKey.generate()
        for method in (0, 1, 2):
            with self.context() as client:
                remote = server.libsshHS_server_new()
                assert remote
                try:
                    cfg = Config(c.sizeof(Config), b"sshhstest", b"id -un")
                    cfg.host_known = 1
                    cfg.host_key[:] = host.public_key().public_bytes_raw()
                    cfg.user_key[:] = self.public
                    assert server.libsshHS_server_start(remote, c.byref(cfg)) == 0
                    if method:
                        cfg.user_key[:] = bytes(32)
                        assert self.set_auth_method(client, method) == 0
                    assert self.start(client, c.byref(cfg)) == 0
                    drivers = [(self.next, self.reply, client), (server.libsshHS_server_next,
                               server.libsshHS_server_reply, remote)]
                    queues = [deque(), deque()]
                    ev = Event()
                    output = bytearray()
                    for _ in range(500):
                        progress = False
                        done = False
                        for side, (poll, respond, ctx) in enumerate(drivers):
                            kind = poll(ctx, c.byref(ev))
                            if kind <= 0:
                                if side == 0:
                                    assert kind == (-7 if method else 0), (method, kind)
                                    done = True
                                    break
                                continue
                            data = c.string_at(ev.data, ev.length) if kind != 1 and ev.length else b""
                            answer = b""
                            if kind == 1:
                                if not queues[side]:
                                    continue
                                packet = queues[side].popleft()
                                answer = packet[:ev.length]
                                if len(packet) > ev.length:
                                    queues[side].appendleft(packet[ev.length:])
                            elif kind == 2:
                                queues[1-side].append(data)
                            elif kind == 3:
                                assert side or not method
                                answer = (host if side else self.identity).sign(data)
                            elif kind == 4:
                                assert not side
                            elif kind == 5:
                                assert side and not method
                                answer = struct.pack(">II", 0, 2) + b"ok" + bytes(4)
                            elif kind == 6:
                                assert not side and not method
                                output.extend(data)
                            else:
                                raise AssertionError(("unexpected event", side, kind))
                            assert respond(ctx, answer, len(answer)) == 0
                            progress = True
                        if done:
                            break
                        assert progress, "both hosts waiting"
                    else:
                        raise AssertionError("event loop limit")
                    assert output == (b"" if method else b"ok")
                finally:
                    server.libsshHS_server_free(remote)
            self.passed(("HotStone Ed25519", "HotStone refuses password without prompt",
                         "HotStone refuses keyboard-interactive without prompt")[method])

    def check(self, name, service, method, expected, *, trust="pin", stop=None,
              after_reply=False, wrong=False, cancel_trust=False, empty=False, shell=False):
        with self.context() as ctx:
            cfg = Config(c.sizeof(Config), b"sshhstest", b"id -un")
            cfg.host_known = int(trust in ("pin", "changed"))
            cfg.host_key[:] = self.public if trust == "changed" else self.host
            if method:
                assert self.set_auth_method(ctx, method) == 0
            else:
                cfg.user_key[:] = self.public
            if shell:
                request = Shell(c.sizeof(Shell), 1, None, b"xterm", 80, 24)
                assert self.add_session(ctx, c.byref(request), 32768) == 0
                cfg.command = None
            if service == "sftp":
                assert self.set_sftp(ctx) == 0
            if trust in ("cert", "bad-cert"):
                host = b"localhost" if trust == "cert" else b"wrong.example"
                assert self.start_host_certificate(ctx, c.byref(cfg), host, self.ca) == 0
            else:
                assert self.start(ctx, c.byref(cfg)) == 0
            assert self.set_auth_method(ctx, 1) == -1
            assert self.reply(ctx, self.password, len(self.password)) == -1
            assert self.set_security_key(ctx, b"ssh:test", 8, 1) == -1
            deadline = time.monotonic() + 15
            with socket.create_connection(("127.0.0.1", self.ports[service]), timeout=6) as sock:
                out, sent = bytearray(), bytearray()
                trusted = False
                replies = 0
                prompts = []
                state = 0
                ev = Event()
                while True:
                    kind = self.next(ctx, c.byref(ev))
                    assert time.monotonic() < deadline, name
                    if kind <= 0:
                        assert kind == expected, (name, kind, expected, prompts)
                        assert self.next(ctx, c.byref(ev)) == kind
                        break
                    data = c.string_at(ev.data, ev.length) if kind != 1 and ev.length else b""
                    answer = b""
                    if kind == 1:
                        answer = sock.recv(min(ev.length, 83))
                        if not answer:
                            assert self.stop(ctx, -9) == 0
                            continue
                    elif kind == 2:
                        sent.extend(data)
                        sock.sendall(data)
                    elif kind in (4, 9):
                        assert not trusted
                        if kind == 4:
                            assert data == self.host and trust == "pin"
                        else:
                            assert trust == "cert"
                            answer = b"\x01"
                        if cancel_trust:
                            assert self.stop(ctx, -11) == 0
                            continue
                        trusted = True
                    elif kind == 3:
                        assert trusted and not method
                        answer = self.identity.sign(data)
                    elif kind in (54, 55):
                        assert trusted and method == 2
                        assert ev.value <= 16
                        data.decode()
                        assert self.reply(ctx, b"x", 1) == -1
                        assert (kind == 54 and state == 0) or (kind == 55 and state == 1)
                        state = 1 if kind == 54 else ev.value
                    elif kind in (52, 56):
                        assert trusted and kind == (52 if method == 1 else 56)
                        assert ev.value == 0
                        if kind == 56:
                            assert state > 0 and data
                            state -= 1
                        else:
                            assert not data and self.reply(ctx, None, 0) == -1
                        prompts.append(kind)
                        assert self.reply(ctx, None, 1) == -1
                        assert self.reply(ctx, b"\xff", 1) == -1
                        limit = 4096 if kind == 52 else 2048
                        assert self.reply(ctx, b"x" * (limit + 1), limit + 1) == -1
                        repeat = Event()
                        assert self.next(ctx, c.byref(repeat)) == kind and repeat.data == ev.data
                        if stop and not after_reply:
                            assert self.stop(ctx, stop) == 0
                            continue
                        answer = b"" if empty else (b"incorrect" if wrong else self.password)
                    elif kind in (6, 7):
                        assert kind == 6 and trusted
                        out.extend(data)
                    elif kind == 38 and shell:
                        answer = b"\x01"  # Wait for the next transport packet.
                    elif kind in (15, 17, 35, 36, 39) and shell:
                        if kind == 15:
                            out.extend(data)
                        elif kind == 36:
                            assert int.from_bytes(data, "big") == 0
                    elif kind == 20:
                        assert service == "sftp" and trusted
                        if not replies:
                            answer = struct.pack(">BII", 16, 1, 1) + b"."  # SSH_FXP_REALPATH
                    elif kind == 21:
                        assert data[:5] == struct.pack(">BI", 104, 1) and b"/home/sshhstest" in data
                        replies += 1
                    else:
                        raise AssertionError((name, kind))
                    assert self.reply(ctx, answer, len(answer)) == 0
                    if kind in (52, 56) and stop and after_reply:
                        assert self.stop(ctx, stop) == 0
                assert self.password not in sent
                n = c.c_size_t()
                addr = self.auth_banner(ctx, c.byref(n))
                banner = c.string_at(addr, n.value) if n.value else b""
                if not expected:
                    assert ev.value == 0 and trusted and b"Test server" in banner
                    if shell:
                        assert b"sshhstest\r\n" in out
                    else:
                        assert (out, replies) == ((b"", 1) if service == "sftp" else (b"sshhstest\n", 0))
                else:
                    assert not out and not replies
                if trust in ("changed", "unknown", "bad-cert") or cancel_trust:
                    assert not trusted and not banner
                if not method or not trusted or service == "key" or (service == "ki" and method == 1):
                    assert prompts == []
                else:
                    assert prompts == [52 if method == 1 else 56], (name, prompts)
                assert self.password not in banner
        self.passed(name)

    def run(self, args):
        self.policy()
        if args.server:
            self.hotstone(args.server, args.header)
        if not args.image:
            return
        with peer(args, self.password, self.identity) as (self.ports, self.host, self.ca):
            self.check("default Ed25519", "key", 0, 0)
            for mode, port in [(1, "pw"), (2, "ki")]:
                self.check(f"{port} + exec", port, mode, 0)
                self.check(f"{port} + PTY shell", port, mode, 0, shell=True)
                self.check(f"{port} + certificate", port, mode, 0, trust="cert")
                self.check(f"{port} + read-only SFTP", "sftp", mode, 0)
                self.check(f"{port} wrong answer", port, mode, -7, wrong=True)
                self.check(f"{port} not offered", "key", mode, -7)
                self.check(f"{port} missing pin", port, mode, -5, trust="unknown")
                self.check(f"{port} changed pin", port, mode, -6, trust="changed")
                self.check(f"{port} wrong principal", port, mode, -15, trust="bad-cert")
                self.check(f"{port} cancel trust", port, mode, -11, cancel_trust=True)
                self.check(f"{port} cancel prompt", port, mode, -11, stop=-11)
                self.check(f"{port} timeout prompt", port, mode, -10, stop=-10)
                self.check(f"{port} cancel queued reply", port, mode, -11, stop=-11, after_reply=True)
            self.check("empty keyboard response", "ki", 2, -7, empty=True)
            self.check("partial success fails closed", "both", 1, -7)
            self.check("no silent password to keyboard fallback", "ki", 1, -7)
        print(f"PASS {self.total} Windows client cases")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run without -O so contract checks stay active")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--client", required=True, type=Path)
    parser.add_argument("--header", default=ROOT / "include/libsshHS.h", type=Path)
    parser.add_argument("--distro", default="Ubuntu-24.04")
    parser.add_argument("--server", type=Path, help="Unmodified HotStone server DLL")
    parser.add_argument("--image", help="Debian 13 rootfs path inside WSL")
    options = parser.parse_args()
    if not options.server and not options.image:
        parser.error("Choose at least one test peer with --server or --image")
    Suite(options.client, options.header).run(options)
