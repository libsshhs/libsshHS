"""Bounded RFC 9987 identity-list/sign endpoint for an application-owned local signer."""
import struct
from collections.abc import Callable
from dataclasses import dataclass


def field(data):
    return struct.pack(">I", len(data)) + data


def read_field(data):
    if len(data) < 4:
        raise ValueError("Missing length")
    length = int.from_bytes(data[:4], "big")
    if length > len(data)-4:
        raise ValueError("Incomplete field")
    return data[4:4+length], data[4+length:]


def read_exact(stream, size):
    data = bytearray()
    while len(data) < size:
        chunk = stream.read(size - len(data))
        if not chunk:
            break
        data.extend(chunk)
    return bytes(data)


@dataclass(frozen=True)
class Identity:
    blob: bytes
    label: bytes
    # The callback authorizes this exact request, returns the SSH signature
    # body (string signature for Ed25519, plus flags/counter for SK), or refuses.
    sign: Callable[[bytes], bytes]


class Agent:
    def __init__(self, identities):
        self.keys = {}
        for key in identities:
            alg, rest = read_field(key.blob)
            public, rest = read_field(rest)
            if alg == b"sk-ssh-ed25519@openssh.com":
                app, rest = read_field(rest)
                if not app.startswith(b"ssh:") or len(app) > 255:
                    raise ValueError("Invalid security-key application")
            elif alg != b"ssh-ed25519":
                raise ValueError("Unsupported identity")
            if len(public) != 32 or rest or len(key.label) > 512 or key.blob in self.keys or len(self.keys) >= 16:
                raise ValueError("Invalid or duplicate identity")
            self.keys[key.blob] = alg, key

    def reply(self, body):
        if body == b"\x0b":
            return b"\x0c" + struct.pack(">I", len(self.keys)) + b"".join(
                field(key.blob)+field(key.label) for _, key in self.keys.values())
        if len(body) > 262144 or body[:1] != b"\x0d":
            return b"\x05"
        try:
            blob, rest = read_field(body[1:])
            data, flags = read_field(rest)
            if flags != bytes(4):
                return b"\x05"
            alg, key = self.keys[blob]
            body = key.sign(data)
            raw, tail = read_field(body)
            if len(raw) != 64 or len(tail) != (0 if alg == b"ssh-ed25519" else 5):
                return b"\x05"
            return b"\x0e" + field(field(alg) + body)
        except (KeyError, ValueError, PermissionError, TimeoutError):
            return b"\x05"

    def serve(self, stream):
        """One local stream supplied by the embedding host, with its own deadline."""
        while True:
            header = read_exact(stream, 4)
            if not header:
                return
            size = int.from_bytes(header, "big")
            if len(header) != 4 or not 1 <= size <= 262144:
                raise ValueError("Invalid agent frame")
            data = read_exact(stream, size)
            if len(data) != size:
                raise ValueError("Incomplete agent frame")
            stream.write(field(self.reply(data)))
            stream.flush()
