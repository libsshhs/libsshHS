"""Windows auth.2 DLL and isolated OpenSSH. Test identities exist in memory only."""
import argparse
import base64
import ctypes as c
import io
import runpy
import subprocess as sp
import tempfile
from hashlib import sha256
from pathlib import Path
import socket
import struct
import time

from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils
from windows_client_auth import Config, Event, ROOT, Suite, peer

SK = b"sk-ecdsa-sha2-nistp256@openssh.com"
APP = b"ssh:hotstone"


def field(data):
    return struct.pack(">I", len(data)) + data


def mp(n):
    return field(n.to_bytes((n.bit_length() + 8) // 8))


def signed_sk(key, data, flags, app=APP):
    tail = struct.pack(">BI", flags, 11)
    assertion = sha256(app).digest() + tail + sha256(data).digest()
    r, s = utils.decode_dss_signature(key.sign(assertion, ec.ECDSA(hashes.SHA256())))
    return field(SK) + field(mp(r) + mp(s)) + tail


class Interop(Suite):
    def prepare(self):
        self.rsa = rsa.generate_private_key(65537, 3072)
        self.rsa_line = self.rsa.public_key().public_bytes(ser.Encoding.OpenSSH, ser.PublicFormat.OpenSSH)
        self.rsa_blob = base64.b64decode(self.rsa_line.split()[1])
        self.private = self.rsa.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.OpenSSH,
                                              ser.BestAvailableEncryption(self.password))
        self.plain = self.rsa.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.OpenSSH, ser.NoEncryption())
        self.ec = ec.generate_private_key(ec.SECP256R1())
        point = self.ec.public_key().public_bytes(ser.Encoding.X962, ser.PublicFormat.UncompressedPoint)
        self.sk = field(SK) + field(b"nistp256") + field(point) + field(APP)
        self.sk_line = SK + b" " + base64.b64encode(self.sk)

    def inputs(self):
        with self.context() as ctx:
            assert self.set_rsa_key_file(ctx, self.private, len(self.private), b"wrong", 5, 0) == -13
            assert self.set_rsa_key_file(ctx, self.private, len(self.private), None, 0, 1) == -14
            assert self.set_rsa_key_file(ctx, self.plain, len(self.plain), None, 0, 257) == -14
            assert self.set_rsa_key_file(ctx, self.plain, len(self.plain), None, 0, 0) == 0
            assert self.set_auth_method(ctx, 1) == -1
            assert self.set_security_key(ctx, APP, len(APP), 1) == -1
        self.passed("encrypted key unlock, work limit, mutually exclusive methods")
        with self.context() as ctx:
            for blob in (b"x", self.sk[:-1], self.sk + b"x", self.sk.replace(APP, b"bad:hotstone"),
                         self.sk.replace(b"nistp256", b"nistp384"), self.rsa_blob[:-1],
                         self.rsa_blob + b"x", field(b"ssh-rsa") + mp(65537) + mp(2**1023 + 1),
                         field(b"ssh-rsa") + mp(2) + mp(2**2047 + 1),
                         field(b"ssh-rsa") + field(b"\0\x01") + mp(2**2047 + 1)):
                assert self.set_public_key_blob(ctx, blob, len(blob), 0) < 0
                assert self.set_rsa_host_key(ctx, blob, len(blob)) < 0
            assert self.set_public_key_blob(ctx, self.sk, len(self.sk), 2) < 0
            assert self.set_socks5(ctx) == 0 and self.set_socks5(ctx) < 0
            assert self.set_sftp(ctx) < 0 and self.set_forward_endpoint(ctx, 1, b"localhost", 9, 1) < 0
        self.passed("invalid keys and conflicting tunnel settings rejected")

    def sign_blob(self, data, value, case):
        if value == 1:
            flags = {"no-up": 4, "no-uv": 1, "bad-flags": 0x85}.get(case, 5)
            sig = signed_sk(self.ec, data, flags, b"ssh:wrong" if case == "bad-app" else APP)
            if case == "bad-counter":
                sig = sig[:-1] + b"\x7f"
            if case == "trailing":
                sig += b"x"
            return sig
        assert value in (256, 512)
        digest = hashes.SHA256() if value == 256 else hashes.SHA512()
        signed = self.rsa.sign(data, padding.PKCS1v15(), digest)
        if case == "wrong-sig":
            signed = bytes(len(signed))
        name = b"ssh-rsa" if case == "sha1-tag" else f"rsa-sha2-{value}".encode()
        return field(name) + field(signed)

    def login(self, case, mode, result=0, endpoint="key", host="ed"):
        with self.context() as ctx, socket.create_connection(("127.0.0.1", self.ports[endpoint]), timeout=8) as sock:
            cfg = Config(c.sizeof(Config), b"sshhstest", b"id -un")
            if host == "ed":
                cfg.host_known = 1
                cfg.host_key[:] = self.host
            else:
                pin = self.rsa_host if host == "rsa" else self.rsa_blob
                assert self.set_rsa_host_key(ctx, pin, len(pin)) == 0
                cfg.host_known = 1
                assert self.start(ctx, c.byref(cfg)) < 0
                cfg.host_known = 0
            if mode in ("file", "plain"):
                key, pwd = (self.private, self.password) if mode == "file" else (self.plain, b"")
                assert self.set_rsa_key_file(ctx, key, len(key), pwd, len(pwd), 0) == 0
            elif mode in ("rsa", "sk"):
                key = self.sk if mode == "sk" else self.rsa_blob
                assert self.set_public_key_blob(ctx, key, len(key), int(mode == "sk")) == 0
            elif mode == "password":
                assert self.set_auth_method(ctx, 1) == 0
            else:
                cfg.user_key[:] = self.public
            tunnel = endpoint == "tunnel"
            if tunnel:
                if case == "fixed TCP after RSA host rekey":
                    assert self.set_forward_endpoint(ctx, 1, b"127.0.0.1", 9, self.ports["ipv4"]) == 0
                    sessions = self.fixed(ctx)
                else:
                    assert self.set_socks5(ctx) == 0
                    sessions = self.tunnels(ctx)
                next(sessions)
            assert self.start(ctx, c.byref(cfg)) == 0
            assert self.set_socks5(ctx) == -1
            ev = Event()
            output = bytearray()
            approved = False
            signed = []
            deadline = time.monotonic() + 35
            while True:
                assert time.monotonic() < deadline
                kind = self.next(ctx, c.byref(ev))
                if kind <= 0:
                    assert kind == result, (case, kind, result, signed)
                    break
                data = c.string_at(ev.data, ev.length) if kind != 1 and ev.length else b""
                answer = b""
                if kind == 1:
                    answer = sock.recv(min(251, ev.length))
                    assert answer, (case, "unexpected EOF")
                elif kind == 2:
                    sock.sendall(data)
                elif kind == 4:
                    assert not approved and data == (self.host if host == "ed" else self.rsa_host)
                    approved = True
                elif kind == 3:
                    assert approved and mode == "ed"
                    answer = self.identity.sign(data)
                elif kind == 52:
                    assert approved and mode == "password"
                    answer = self.password
                elif kind == 57:
                    assert approved and mode in ("rsa", "sk")
                    assert not signed and ev.value == (1 if mode == "sk" else 256 if endpoint == "only256" else 512)
                    signed.append(ev.value)
                    assert self.reply(ctx, None, 0) == -1
                    if case == "refusal":
                        assert self.stop(ctx, -16) == 0
                        continue
                    answer = self.sign_blob(data, ev.value, case)
                elif kind == 6:
                    output.extend(data)
                elif tunnel:
                    answer = sessions.send((kind, ev.value, data))
                else:
                    raise AssertionError((case, kind))
                assert self.reply(ctx, answer, len(answer)) == 0
            if result == 0:
                assert approved and ev.value == 0
                assert output == (b"" if tunnel else b"sshhstest\n")
                if tunnel:
                    assert next(sessions, None) is None
            else:
                assert not output
            if result == -6:
                assert not approved and not signed
            if mode in ("sk", "rsa") and result != -6:
                assert len(signed) == 1
        self.passed(case)

    def agent(self, args):
        app = runpy.run_path(str(args.example))
        lib = app["load_api"](args.client)
        command = ["wsl.exe", "-d", args.distro, "--", "/usr/bin/python3", "-I", "-B",
                   "tests/windows_agent_peer.py", args.provider]
        with tempfile.TemporaryDirectory() as work, sp.Popen(
                command, cwd=ROOT, stdin=sp.PIPE, stdout=sp.PIPE) as signer:
            try:
                lines = [signer.stdout.readline().strip() for _ in range(2)]
                assert all(lines)
                flags_seen = []

                class Pipe:
                    def write(self, data):
                        n = signer.stdin.write(data)
                        signer.stdin.flush()
                        return n

                    def read(self, n):
                        return signer.stdout.read(n)

                def sign(blob, message, flags=0):
                    flags_seen.append(flags)
                    return app["agent_exchange"](Pipe(), blob, message, flags)

                with peer(args, self.password, self.identity, lines) as (ports, host, rsa_host):
                    for key, port, uv, pin, expect in [(0, "key", False, rsa_host, 4),
                                                        (0, "only256", False, host, 2),
                                                        (1, "key", True, host, 0)]:
                        path = Path(work) / "key.pub"
                        path.write_bytes(lines[key] + b"\n")
                        identity = app["read_public"](path, (app["SK"], app["EC_SK"], app["RSA"]))
                        out = io.BytesIO()
                        with socket.create_connection(("127.0.0.1", ports[port]), timeout=12) as sock:
                            status = app["run_client"](lib, sock, "sshhstest", "id -un", pin,
                                                       identity, uv, sign, stdout=out)
                        assert status == 0 and out.getvalue() == b"sshhstest\n", (key, status)
                        assert flags_seen[-1] == expect
                        self.passed(f"OpenSSH agent {['RSA SHA-512', 'RSA SHA-256', 'ECDSA-SK UV'][len(flags_seen)-1]}")
                assert signer.wait(timeout=12) == 0
            finally:
                signer.stdin.close()

    def run(self, args):
        self.prepare()
        self.inputs()
        with peer(args, self.password, self.identity, (self.rsa_line, self.sk_line)) as result:
            self.ports, self.host, self.rsa_host = result
            self.login("RSA encrypted OpenSSH file and RSA host", "file", host="rsa")
            self.login("RSA plain OpenSSH file and Ed25519 host", "plain")
            self.login("RSA external SHA-512", "rsa")
            self.login("RSA external SHA-256", "rsa", endpoint="only256")
            self.login("RSA pin mismatch", "rsa", -6, host="wrong")
            self.login("RSA host and password", "password", host="rsa", endpoint="pw")
            self.login("wrong-sig", "rsa", -7)
            self.login("sha1-tag", "rsa", -7)
            self.login("ECDSA-SK P-256 UP+UV", "sk")
            self.login("refusal", "sk", -16)
            for case in ("no-up", "no-uv", "bad-flags", "bad-counter", "bad-app", "trailing"):
                self.login(case, "sk", -7)
            self.login("fixed TCP after RSA host rekey", "ed", endpoint="tunnel", host="rsa")
            self.login("dynamic SOCKS5", "ed", endpoint="tunnel")
        if args.provider:
            self.agent(args)
        print(f"PASS {self.total} Windows interop cases")

    def fixed(self, ctx):
        kind, value, data = yield
        assert (kind, value) == (50, 1)
        assert data == field(b"127.0.0.1") + struct.pack(">I", self.ports["ipv4"])
        assert self.request_rekey(ctx) == 0
        kind, value, data = yield b""
        assert (kind, value) == (23, 1)
        info = (c.c_uint32 * 5)()
        assert self.transport_info(ctx, info) == 0 and info[0] == 2
        reply = b"\x02" + field(b"127.0.0.1") + struct.pack(">I", 12000)
        sent = False
        received = bytearray()
        while True:
            kind, value, data = yield reply
            reply = b""
            if kind == 23 and value == 2:
                if not sent:
                    reply = b"\x03fixed"
                    sent = True
                else:
                    reply = b"\x04" if received == b"fixed" else b"\x01"
            elif kind == 24:
                received.extend(data)
            elif kind == 26:
                assert received == b"fixed"
                assert self.cancel_forward(ctx) == 0
                break
            else:
                assert kind == 25
        kind, _, _ = yield b""
        assert kind == 27
        yield b""

    def tunnels(self, ctx):
        kind, value, data = yield
        assert (kind, value, data) == (50, 5, b"")
        kind, value, data = yield b""
        hello = b"\x05\x01\x00"
        origin = b"\x02" + field(b"127.0.0.1") + struct.pack(">I", 12000)
        ipv4 = b"\x01\x7f\0\0\x01"
        ipv6 = b"\x04" + bytes(15) + b"\x01"
        dns = b"\x03\x09localhost"
        port4, port6 = self.ports["ipv4"], self.ports["ipv6"]

        def request(addr, port):
            return hello + b"\x05\x01\x00" + addr + struct.pack(">H", port)

        for label, packet, code, target, allowed in [
            ("reject non-loopback origin", b"", None, None, False),
            ("reject unsupported methods", b"\x05\x01\x02", 255, None, False),
            ("reject UDP", hello + b"\x05\x03\x00\x01", 7, None, False),
            ("reject BIND", hello + b"\x05\x02\x00\x01", 7, None, False),
            ("reject malformed DNS name", hello + b"\x05\x01\x00\x03\x03a\x00b", 8, None, False),
            ("reject unknown address type", hello + b"\x05\x01\x00\x09", 8, None, False),
            ("reject port zero", request(ipv4, 0), 2, None, False),
            ("reject truncated request", hello + b"\x05\x01\x00", None, None, False),
            ("application denial", request(ipv4, port4), 2, (b"127.0.0.1", port4), False),
            ("server denial", request(ipv4, 1), 2, (b"127.0.0.1", 1), True),
            ("IPv4 CONNECT", request(ipv4, port4), 0, (b"127.0.0.1", port4), True),
            ("DNS CONNECT", request(dns, port4), 0, (b"localhost", port4), True),
            ("IPv6 CONNECT", request(ipv6, port6), 0, (b"::1", port6), True),
        ]:
            assert (kind, value) == (23, 1), (label, kind, value)
            reply = origin if packet else b"\x02" + field(b"192.0.2.1") + struct.pack(">I", 12000)
            pending = packet
            local = bytearray()
            authorized = False
            received = bytearray()
            payload = bytes(range(256)) * 11
            sent = False
            while True:
                kind, value, data = yield reply
                reply = b""
                if kind == 58:
                    assert 0 < value <= 255 and packet
                    assert self.reply(ctx, bytes(value + 1), value + 1) == -1
                    reply, pending = pending[:1], pending[1:]  # Deliberately fragmented.
                elif kind == 59:
                    local.extend(data)
                elif kind == 60:
                    assert not authorized and target
                    assert data == field(target[0]) + struct.pack(">I", target[1]), label
                    authorized = True
                    reply = bytes([allowed])
                elif kind == 23 and value == 2:
                    assert code == 0 and local == b"\x05\0\x05\0\0\x01" + bytes(6), (label, local)
                    if not sent:
                        assert int.from_bytes(data, "big") >= len(payload)
                        sent = True
                        reply = b"\x03" + payload
                    elif received == payload:
                        reply = b"\x04"
                    else:
                        reply = b"\x01"
                elif kind == 24:
                    received.extend(data)
                elif kind == 25:
                    assert received == payload
                elif kind == 26:
                    break
                else:
                    raise AssertionError((label, kind, value))
            assert not pending and authorized == bool(target)
            assert received == (payload if code == 0 else b"")
            want = b"\x05\xff" if code == 255 else (b"\x05\x00" if packet else b"")
            if code not in (255, None):
                want += bytes([5, code, 0, 1]) + bytes(6)
            assert local == want, (label, local, want)
            self.passed(label)
            if code == 0 and target[0] == b"::1":
                assert self.cancel_forward(ctx) == 0
            kind, value, data = yield b""
        assert kind == 27
        yield b""


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run without -O so contract checks stay active")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--client", required=True, type=Path)
    parser.add_argument("--header", default=ROOT / "include/libsshHS.h", type=Path)
    parser.add_argument("--distro", default="Ubuntu-24.04")
    parser.add_argument("--image", required=True)
    parser.add_argument("--provider", help="Path to OpenSSH sk-dummy.so in the WSL test environment")
    parser.add_argument("--example", type=Path, default=ROOT / "client/examples/hotstone-sk-client.py")
    options = parser.parse_args()
    Interop(options.client, options.header).run(options)
