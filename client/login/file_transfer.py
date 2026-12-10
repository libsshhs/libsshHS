"""Serial SFTP v3 operations driven by the native client's NEXT/REPLY events."""
import os
import posixpath
import secrets
import struct
import tempfile
from pathlib import Path


def field(data):
    return struct.pack(">I", len(data)) + data


class Status(OSError):
    def __init__(self, code):
        meanings = {1: "end of file", 2: "file not found", 3: "permission denied",
                    4: "operation failed (the destination may already exist)", 8: "operation unsupported"}
        super().__init__(f"SFTP {code}: {meanings.get(code, 'server error')}")
        self.code = code


def request(op, args, expected=101):
    body = yield op, args
    if body[0] == 101:
        code = int.from_bytes(body[5:9], "big")
        if code:
            raise Status(code)
    if body[0] != expected:
        raise ValueError(f"Unexpected SFTP reply to operation {op}")
    return body[5:]


def file_handle(path, flags):
    return (yield from request(3, field(path.encode()) + struct.pack(">II", flags, 0), 102))


def download(remote, local):
    handle = yield from file_handle(remote, 1)
    target = Path(local)
    temp = None
    try:
        with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as stream:
            temp = Path(stream.name)
            offset = 0
            while True:
                try:
                    reply = yield from request(5, handle + struct.pack(">QI", offset, 32768), 103)
                except Status as error:
                    if error.code == 1:
                        break
                    raise
                block = reply[4:]
                if not block:
                    raise ValueError("Empty SFTP data block")
                stream.write(block)
                offset += len(block)
            stream.flush()
            os.fsync(stream.fileno())
        yield from request(4, handle)
        os.replace(temp, target)
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)


def upload(local, remote, replace):
    directory, name = posixpath.split(remote)
    if name in ("", ".", ".."):
        raise ValueError("Supply the destination file name")
    temp = posixpath.join(directory, ".hotstone-upload-" + secrets.token_hex(16))
    with open(local, "rb") as stream:
        handle = yield from file_handle(temp, 2 | 8 | 32)
        try:
            offset = 0
            while block := stream.read(32768):
                yield from request(6, handle + struct.pack(">Q", offset) + field(block))
                offset += len(block)
            yield from request(4, handle)
            pair = field(temp.encode()) + field(remote.encode())
            if replace:
                yield from request(200, field(b"posix-rename@openssh.com") + pair)
            else:
                yield from request(18, pair)
        except (OSError, ValueError):
            try:
                yield from request(13, field(temp.encode()))
            except Status:
                pass
            raise


def directory_names(data):
    # The native library validates the complete NAME packet before this event.
    cursor = 4
    def number():
        nonlocal cursor
        value = struct.unpack_from(">I", data, cursor)[0]
        cursor += 4
        return value

    def string():
        nonlocal cursor
        length = number()
        cursor += length
        return data[cursor - length:cursor]

    for _ in range(int.from_bytes(data[:4], "big")):
        name = string()
        string()
        flags = number()
        for flag, size in ((1, 8), (2, 8), (4, 4), (8, 8)):
            if flags & flag:
                cursor += size
        if flags & 0x80000000:
            for _ in range(number()):
                string()
                string()
        yield name


def listing(path):
    handle = yield from request(11, field(path.encode()), 102)
    while True:
        try:
            names = yield from request(12, handle, 104)
        except Status as error:
            if error.code == 1:
                break
            raise
        for name in directory_names(names):
            print(ascii(name.decode("utf-8", errors="backslashreplace"))[1:-1])
    yield from request(4, handle)


class Transfer:
    def __init__(self, operations):
        self.operations = operations
        self.current = next(operations)
        self.sequence = 0

    def event(self, kind, value, data):
        if kind == 20:
            if self.current is None:
                return b""
            self.sequence = (self.sequence + 1) & 0xffffffff
            op, payload = self.current
            return struct.pack(">BI", op, self.sequence) + payload
        if kind != 21 or self.current is None or int.from_bytes(data[1:5], "big") != self.sequence:
            raise ValueError("Unexpected SFTP event or request ID")
        try:
            self.current = self.operations.send(data)
        except StopIteration:
            self.current = None
        return b""
