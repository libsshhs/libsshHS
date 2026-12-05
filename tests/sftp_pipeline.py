"""P25/P26: native SFTP client against private OpenSSH and controlled v3 responses."""
import argparse
import ctypes as C
import getpass
import os
import runpy
import shlex
import struct
import subprocess as sp
import sys
import tempfile
from pathlib import Path

from m4_parallel_exec import ROOT, child, sdk, winpath
from sftp_client import field


def u32(n):
    return struct.pack(">I", n)


class Pending(C.Structure):
    _fields_ = [(name, C.c_uint32) for name in ("id", "transfer", "operation", "cancelled")]


class Client:
    def __init__(self, lib, ctx, event, key):
        self.lib, self.ctx, self.event, self.key = lib, ctx, event, key

    def reply(self, body):
        return self.lib.libsshHS_client_reply(self.ctx, body, len(body))

    def event_data(self):
        while True:
            kind = self.lib.libsshHS_client_next(self.ctx, C.byref(self.event))
            buf = C.string_at(self.event.data, self.event.length) if kind != 1 and self.event.length else b""
            if kind not in (1, 2, 3, 4):
                return kind, self.event.value, buf
            answer = b""
            if kind == 1:
                answer = os.read(sys.stdin.fileno(), min(self.event.length, 65536))
                if not answer:
                    assert self.lib.libsshHS_client_stop(self.ctx, -9) == 0
                    continue
            elif kind == 2:
                sys.stdout.buffer.write(buf)
                sys.stdout.buffer.flush()
            elif kind == 3:
                answer = self.key.sign(buf)
            assert self.reply(answer) == 0

    def snapshot(self):
        entries = (Pending * 16)()
        count = self.lib.libsshHS_client_sftp_pending(self.ctx, None, 0)
        assert 0 <= count <= 16
        assert self.lib.libsshHS_client_sftp_pending(self.ctx, entries, 16) == count
        return {p.id: (p.transfer, p.operation, p.cancelled) for p in list(entries)[:count]}

    def schedule(self, action, invalid=()):
        kind, slots, _ = self.event_data()
        assert kind == 42 and slots == 3 - len(self.snapshot()), (kind, slots)
        for bad in invalid:
            before = self.snapshot()
            assert self.reply(bad) == -1 and self.snapshot() == before
        assert self.reply(action) == 0

    def submit(self, op, ident, args, transfer=1):
        self.schedule(b"\x01" + u32(transfer) + bytes([op]) + u32(ident) + args)
        assert self.snapshot()[ident] == (transfer, op, 0)

    def response(self, cancelled=False, group=1):
        self.schedule(b"")
        kind, transfer, data = self.event_data()
        assert (kind, transfer) == (43 if cancelled else 21, group), (kind, transfer)
        ident = int.from_bytes(data[1:5], "big")
        assert ident not in self.snapshot() and self.reply(b"") == 0
        return ident, data


BLOCKS = [(b"block" + bytes([i])) * 599 for i in range(3)]
LARGE = bytes(range(251)) * 640


def exercise(c, mode):
    c.submit(3, 1, field(b"transfer.bin") + struct.pack(">II", 27, 0))
    ident, opened = c.response()
    assert (ident, opened[0]) == (1, 102)
    handle = opened[5:]
    for i, block in enumerate(BLOCKS):
        c.submit(6, i + 10, handle + struct.pack(">Q", i * len(block)) + field(block), transfer=7)
    assert list(c.snapshot()) == [10, 11, 12]
    c.schedule(b"", invalid=[b"\x01" + u32(8) + b"\x11" + u32(10) + field(b"."), b"\x02" + u32(99)])
    kind, group, response = c.event_data()
    first = int.from_bytes(response[1:5], "big")
    assert (kind, group, response[0], response[5:9]) == (21, 7, 101, bytes(4))
    assert first == (10 if mode == "openssh" else 12), first
    assert c.reply(b"") == 0
    if mode == "loss":
        c.schedule(b"")
        kind, _, _ = c.event_data()
        assert kind == -9 and c.snapshot() == {10: (7, 6, 0), 11: (7, 6, 0)}, (kind, c.snapshot())
        return
    c.schedule(b"\x02" + u32(7))
    remaining = set(range(10, 13)) - {first}
    assert set(c.snapshot()) == remaining and all(v == (7, 6, 1) for v in c.snapshot().values())
    # Continue a distinct transfer before the cancelled responses are drained.
    c.submit(11, 30, field(b"."), transfer=8)
    drained = []
    for _ in range(2):
        ident, late = c.response(cancelled=True, group=7)
        assert late[0] == 101
        assert int.from_bytes(late[5:9], "big") == (4 if mode == "reorder" and ident == 11 else 0)
        drained.append(ident)
    assert set(drained) == remaining
    assert c.event_data() == (44, 7, b"") and c.reply(b"") == 0
    ident, directory = c.response(group=8)
    assert (ident, directory[0]) == (30, 102)
    c.submit(12, 31, directory[5:], transfer=8)
    ident, names = c.response(group=8)
    assert ident == 31 and names[0] == 104 and b"transfer.bin" in names
    if mode == "openssh":
        offset = sum(map(len, BLOCKS))
        c.submit(6, 40, handle + struct.pack(">Q", offset) + field(LARGE), transfer=9)
        assert c.response(group=9)[1][5:9] == bytes(4)
        split = len(LARGE) // 2
        for i in range(2):
            c.submit(5, 41 + i, handle + struct.pack(">QI", offset + i * split, split), transfer=9)
        c.submit(6, 43, handle + struct.pack(">Q", offset + len(LARGE)) + field(LARGE), transfer=9)
        answers = dict(c.response(group=9) for _ in range(3))
        for i in range(2):
            assert answers[41 + i][0] == 103 and answers[41 + i][5:] == field(LARGE[i*split:(i+1)*split])
        assert answers[43][0] == 101 and answers[43][5:9] == bytes(4)
    for ident, h in ((32, directory[5:]), (33, handle)):
        c.submit(4, ident, h, transfer=8)
        _, response = c.response(group=8)
        assert response[0] == 101 and response[5:9] == bytes(4)
    assert c.snapshot() == {}
    c.schedule(b"\0", invalid=[b"", b"\x02" + u32(7)])
    assert c.event_data() == (0, 0, b"")


def worker(work, account, library, mode):
    if os.name == "nt":
        sys.path.insert(0, str(ROOT / "build/m3/python"))
    from cryptography.hazmat.primitives import serialization
    api = runpy.run_path(str(ROOT / "Client Bibiliothek/beispiel/hotstone-sk-client.py"))
    lib = api["load_api"](library)
    lib.libsshHS_client_set_sftp_pipeline.argtypes = [C.c_void_p, C.c_uint32]
    lib.libsshHS_client_sftp_pending.argtypes = [C.c_void_p, C.POINTER(Pending), C.c_size_t]
    lib.libsshHS_client_stop.argtypes = [C.c_void_p, C.c_int32]
    def public(name):
        return api["KEY"].from_buffer_copy(api["read_public"](work / (name + ".pub"), b"ssh-ed25519")[1])
    key = serialization.load_ssh_private_key((work / "user").read_bytes(), password=None)
    cfg_type = api["Config"]
    cfg = cfg_type(C.sizeof(cfg_type), account.encode(), b"sftp", public("host"), public("user"), 1)
    ctx = lib.libsshHS_client_new()
    assert ctx
    try:
        assert lib.libsshHS_client_set_sftp_pipeline(ctx, 17) == -1
        assert lib.libsshHS_client_set_sftp_pipeline(ctx, 3) == 0
        assert lib.libsshHS_client_start(ctx, C.byref(cfg)) == 0
        exercise(Client(lib, ctx, api["Event"](), key), mode)
    finally:
        lib.libsshHS_client_free(ctx)


def peer(mode):
    # A standard SSH subsystem can finish without replying to every request.
    # Here it also returns valid v3 replies in a deliberately different order.
    stdin, stdout = sys.stdin.buffer, sys.stdout.buffer
    def send(data):
        stdout.write(field(data))
        stdout.flush()
    def status(ident, code=0):
        send(bytes([101]) + u32(ident) + u32(code) + field(b"") + field(b""))
    waiting = []
    while header := stdin.read(4):
        packet = stdin.read(int.from_bytes(header, "big"))
        op, ident = packet[0], int.from_bytes(packet[1:5], "big")
        if op == 1:
            send(b"\x02" + u32(3))
        elif op in (3, 11):
            send(bytes([102]) + u32(ident) + field(b"file" if op == 3 else b"dir"))
        elif op == 6:
            waiting.append(ident)
            if len(waiting) == 3:
                status(waiting[2])
                if mode == "loss":
                    return
                status(waiting[0])
                status(waiting[1], 4)
        elif op == 12:
            send(bytes([104]) + u32(ident) + u32(1) + field(b"transfer.bin") + field(b"") + u32(0))
        else:
            assert op == 4
            status(ident)


def run(windows):
    with tempfile.TemporaryDirectory(prefix=".hs-sftp-queue-", dir=Path.home()) as tmp:
        work = Path(tmp)
        for key in ("host", "user"):
            sp.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", work / key], check=True, timeout=8)
        account = getpass.getuser()
        executable = Path(__file__).resolve()
        path = winpath if windows else str
        library = sdk("client", windows) / ("bin/sshhs_client.dll" if windows else "lib/libsshhs_client.so")
        for mode in ("openssh", "reorder", "loss"):
            handler = f"internal-sftp -d {work}" if mode == "openssh" else shlex.join([sys.executable, "-B", str(executable), "--peer", mode])
            conf = work / "sshd_config"
            conf.write_text(f"HostKey {work}/host\nAuthorizedKeysFile {work}/user.pub\nAllowUsers {account}\n"
                            "AuthenticationMethods publickey\nPermitRootLogin no\nDisableForwarding yes\nPermitTTY no\n"
                            f"PermitUserRC no\nSubsystem sftp {handler}\nForceCommand {handler}\n")
            cmd = ["python.exe" if windows else sys.executable, "-B", path(executable), "--worker",
                   path(work), account, path(library), mode]
            with child(["/usr/sbin/sshd", "-i", "-e", "-f", str(conf)], stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.DEVNULL) as daemon:
                result = sp.run(cmd, stdin=daemon.stdout, stdout=daemon.stdin, stderr=sp.PIPE, timeout=18, check=False)
                assert result.returncode == 0, (mode, result.stderr.decode(errors="replace"))
            if mode == "openssh":
                assert (work / "transfer.bin").read_bytes() == b"".join(BLOCKS) + LARGE * 2
        print(f"P25/P26 {'Windows' if windows else 'Linux'}: 3 outstanding writes, local cancellation, late success/failure, "
              "one cancellation completion and continued listing; out-of-order replies matched; disconnect left IDs 10/11 "
              "unconfirmed after independently confirmed write 12.")


if __name__ == "__main__":
    if sys.argv[1:2] == ["--peer"]:
        peer(sys.argv[2])
    elif sys.argv[1:2] == ["--worker"]:
        worker(Path(sys.argv[2]), sys.argv[3], Path(sys.argv[4]), sys.argv[5])
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--windows", action="store_true")
        run(parser.parse_args().windows)
