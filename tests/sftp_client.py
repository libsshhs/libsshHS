"""P23/P24: native client file round trips and 64-bit offsets against OpenSSH internal-sftp."""

import argparse
import ctypes as C
import getpass
import hashlib
import os
import runpy
import struct
import subprocess as sp
import sys
import tempfile
from pathlib import Path

from m4_parallel_exec import ROOT, child, winpath
from sftp_fixtures import (
    FILES,
    LOW_GUARD,
    LOW_OFFSET,
    OFFSET,
    REGION,
    check_file,
    check_region,
    field,
    names,
)


def request(op, args, expected):
    body = yield op, args
    assert body[0] == expected, (op, body[:18])
    return body[5:]


def status(op, args, expected=0):
    reply = yield from request(op, args, 101)
    assert int.from_bytes(reply[:4], "big") == expected, (op, expected, reply)


def open_file(path, flags):
    return (yield from request(3, field(path) + struct.pack(">II", flags, 0), 102))


def read_at(handle, offset, length):
    data = bytearray()
    while len(data) < length:
        wanted = min(length - len(data), 65536)
        reply = yield from request(5, handle + struct.pack(">QI", offset + len(data), wanted), 103)
        block = reply[4:]
        assert 0 < len(block) <= wanted and reply == field(block)
        data.extend(block)
    return bytes(data)


def operations():
    for name, content in FILES.items():
        handle = yield from open_file(name.encode(), 2 | 8 | 32)
        for start in range(0, len(content), 32768):
            yield from status(6, handle + struct.pack(">Q", start) + field(content[start:start + 32768]))
        yield from status(4, handle)
        handle = yield from open_file(name.encode(), 1)
        check_file((yield from read_at(handle, 0, len(content))), content)
        yield from status(5, handle + struct.pack(">QI", len(content), 1), 1)  # EOF, also for the empty file
        yield from status(4, handle)

    directory = yield from request(11, field(b"."), 102)
    entries = set()
    while True:
        body = yield 12, directory
        if body[0] == 101:
            assert int.from_bytes(body[5:9], "big") == 1
            break
        assert body[0] == 104
        entries.update(names(body[5:]))
    yield from status(4, directory)
    assert {name.encode() for name in FILES} <= entries
    yield from status(3, field(b"missing.bin") + struct.pack(">II", 1, 0), 2)
    yield from status(3, field(b"read-only.bin") + struct.pack(">II", 2, 0), 3)

    handle = yield from open_file(b"offset.bin", 2 | 8 | 32)
    for pos, part in ((LOW_OFFSET, LOW_GUARD), (OFFSET, REGION)):
        yield from status(6, handle + struct.pack(">Q", pos) + field(part))
    yield from status(4, handle)
    handle = yield from open_file(b"offset.bin", 1)
    attrs = yield from request(8, handle, 105)
    flags, size = struct.unpack_from(">IQ", attrs)
    assert flags & 1 and size == OFFSET + len(REGION)
    assert (yield from read_at(handle, LOW_OFFSET, len(LOW_GUARD))) == LOW_GUARD
    assert (yield from read_at(handle, OFFSET, len(REGION))) == REGION
    yield from status(4, handle)


def worker(work, account, library, driver_path, requests=None, transport=None):
    if os.name == "nt":
        sys.path.insert(0, str(ROOT / "build/m3/python"))
    from cryptography.hazmat.primitives import serialization
    driver = runpy.run_path(str(driver_path))
    lib = driver["load_api"](library)
    lib.libsshHS_client_set_sftp.argtypes = [C.c_void_p]
    key = serialization.load_ssh_private_key((work / "user").read_bytes(), password=None)
    def public(name):
        return driver["KEY"].from_buffer_copy(driver["read_public"](work / (name + ".pub"), b"ssh-ed25519")[1])
    config = driver["Config"]
    cfg = config(C.sizeof(config), account.encode(), b"sftp", public("host"), public("user"), 1)
    ctx = lib.libsshHS_client_new()
    assert ctx
    try:
        assert lib.libsshHS_client_set_sftp(ctx) == 0 and lib.libsshHS_client_start(ctx, C.byref(cfg)) == 0
        if requests is None:
            requests = operations()
        operation = next(requests)
        sequence = 0
        event = driver["Event"]()
        while True:
            kind = lib.libsshHS_client_next(ctx, C.byref(event))
            if kind <= 0:
                assert (kind, event.value, operation) == (0, 0, None), (
                    "SFTP session ended", kind, event.value, "pending opcode", operation[0] if operation else None)
                break
            answer = b""
            if kind == 1:
                n = min(65536, event.length)
                answer = transport.recv(n) if transport is not None else os.read(sys.stdin.fileno(), n)
                assert answer
            elif kind == 2:
                data = C.string_at(event.data, event.length)
                if transport is not None:
                    transport.sendall(data)
                else:
                    sys.stdout.buffer.write(data)
                    sys.stdout.buffer.flush()
            elif kind == 3:
                answer = key.sign(C.string_at(event.data, event.length))
            elif kind == 20 and operation:
                sequence += 1
                op, data = operation
                answer = struct.pack(">BI", op, sequence) + data
            elif kind == 21:
                body = C.string_at(event.data, event.length)
                assert operation is not None and int.from_bytes(body[1:5], "big") == sequence
                try:
                    operation = requests.send(body)
                except StopIteration:
                    operation = None
            else:
                assert kind in (4, 20), kind
            assert lib.libsshHS_client_reply(ctx, answer, len(answer)) == 0
    finally:
        lib.libsshHS_client_free(ctx)


def run(args):
    with tempfile.TemporaryDirectory(prefix=".hs-sftp-", dir=Path.home()) as tmp:
        work = Path(tmp)
        share = work / "share"
        share.mkdir()
        locked = share / "read-only.bin"
        locked.write_bytes(b"untouched")
        locked.chmod(0o400)
        for key in ("host", "user"):
            sp.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", work / key], check=True, timeout=10)
        config = work / "sshd_config"
        account = getpass.getuser()
        config.write_text(f"HostKey {work}/host\nAuthorizedKeysFile {work}/user.pub\nAllowUsers {account}\n"
                          "AuthenticationMethods publickey\nPermitRootLogin no\nDisableForwarding yes\nPermitTTY no\n"
                          f"PermitUserRC no\nSubsystem sftp internal-sftp\nForceCommand internal-sftp -d {share}\n")
        path = winpath if args.windows else str
        cmd = ["python.exe" if args.windows else sys.executable, "-B", path(Path(__file__).resolve()), "--worker",
               path(work), account, path(args.library.resolve()), path(args.driver.resolve())]
        log_path = work / "sshd.log"
        with log_path.open("wb") as log, child(["/usr/sbin/sshd", "-i", "-e", "-f", config],
                                               stdin=sp.PIPE, stdout=sp.PIPE, stderr=log) as daemon:
            proc = sp.run(cmd, stdin=daemon.stdout, stdout=daemon.stdin, stderr=sp.PIPE, timeout=25, check=False)
            daemon.stdin.close()
            daemon.stdout.close()
            assert proc.returncode == 0, (proc.stderr.decode(errors="replace"), log_path.read_text(errors="replace"))
        for name, content in FILES.items():
            check_file((share / name).read_bytes(), content)
        assert locked.read_bytes() == b"untouched"
        check_region(share / "offset.bin")
        print(f"P23 client: OpenSSH upload, download, listing and STATUS 2/3 passed. "
              f"Sizes and SHA-256: {[(len(b), hashlib.sha256(b).hexdigest()) for b in FILES.values()]}")
        print(f"P24 client: {len(REGION)} bytes written and read at offset {OFFSET}; "
              f"low-offset guard and 64-bit file size {OFFSET + len(REGION)} verified.")


if __name__ == "__main__":
    if sys.argv[1:2] == ["--worker"]:
        worker(Path(sys.argv[2]), sys.argv[3], Path(sys.argv[4]), Path(sys.argv[5]))
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--windows", action="store_true")
        parser.add_argument("--library", type=Path, required=True)
        parser.add_argument("--driver", type=Path, default=ROOT / "Client Bibiliothek/beispiel/hotstone-sk-client.py",
                            help="client ctypes adapter from the SDK or extracted Debian package")
        run(parser.parse_args())
