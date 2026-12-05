"""Shared P23/P24 file content and SFTP v3 assertions for the two reference peers."""
import hashlib
import io
import struct

FILES = {"empty.bin": b"", "large.bin": bytes(range(251)) * 1201}
OFFSET = 2**32 + 1701
LOW_OFFSET = OFFSET - 2**32
LOW_GUARD = b"low-offset guard remains intact"
REGION = bytes(range(251)) * 220


def field(data):
    return struct.pack(">I", len(data)) + data


def number(stream):
    return struct.unpack(">I", stream.read(4))[0]


def string(stream):
    length = number(stream)
    data = stream.read(length)
    assert len(data) == length
    return data


def names(payload):
    """Extract the filenames from a validated v3 NAME response."""
    stream = io.BytesIO(payload)
    entries = []
    for _ in range(number(stream)):
        entries.append(string(stream))
        string(stream)  # longname
        flags = number(stream)
        for flag, size in ((1, 8), (2, 8), (4, 4), (8, 8)):
            if flags & flag:
                assert len(stream.read(size)) == size
        if flags & (1 << 31):
            for _ in range(number(stream)):
                string(stream)
                string(stream)
    assert not stream.read(1)
    return entries


def check_file(data, expected):
    assert len(data) == len(expected)
    assert hashlib.sha256(data).digest() == hashlib.sha256(expected).digest()


def check_region(path):
    assert path.stat().st_size == OFFSET + len(REGION)
    with path.open("rb") as f:
        f.seek(LOW_OFFSET)
        assert f.read(len(LOW_GUARD)) == LOW_GUARD
        f.seek(OFFSET - 1)
        assert f.read(1) == b"\0"
        assert f.read(len(REGION)) == REGION and not f.read(1)
