"""Regenerate the fixed SSH transcript and record vectors with Python cryptography."""

import hashlib
import struct
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.poly1305 import Poly1305


def field(data):
    return struct.pack(">I", len(data)) + data


def stream(key, seq, counter, data):
    iv = counter.to_bytes(8, "little") + seq.to_bytes(8, "big")
    return Cipher(algorithms.ChaCha20(key, iv), None).encryptor().update(data)


def kdf(digest, k, h, sid, letter, length):
    b = digest(k + h + bytes([ord(letter)]) + sid).digest()
    while len(b) < length:
        b += digest(k + h + b).digest()
    return b[:length]


def main():
    rows = []
    for name in ["curve", "ml", "ntru"]:
        digest = hashlib.sha512 if name == "ntru" else hashlib.sha256
        sid = None
        for epoch in (0, 1):
            x = bytes([0, 128 + epoch]) + bytes(range(30))
            pq = bytes(range(32))
            k = (
                field(b"\0" + x[1:])
                if name == "curve"
                else field(digest(pq + x).digest())
            )
            parts = [
                b"SSH-2.0-client",
                b"SSH-2.0-server",
                bytes([20, epoch]),
                bytes([20, 7]),
                b"host",
                b"client-key",
                b"server-key",
            ]
            h = digest(b"".join(map(field, parts)) + k).digest()
            if sid is None:
                sid = h

            for direction in ["c2s", "s2c"]:
                key_letter, iv_letter = ("C", "A") if direction == "c2s" else ("D", "B")
                for cipher in ["chacha", "aes"]:
                    key = kdf(
                        digest, k, h, sid, key_letter, 64 if cipher == "chacha" else 32
                    )
                    iv = kdf(digest, k, h, sid, iv_letter, 12)
                    for i, size in enumerate([16, 48]):
                        seq = 0 if i == 0 else 1
                        body = bytes((a + epoch) % 256 for a in range(size))
                        header = struct.pack(">I", size)
                        if cipher == "aes":
                            nonce = iv[:4] + (
                                int.from_bytes(iv[4:], "big") + i
                            ).to_bytes(8, "big")
                            sealed = header + AESGCM(key).encrypt(nonce, body, header)
                        else:
                            header = stream(key[32:], seq, 0, header)
                            ct = stream(key[:32], seq, 1, body)
                            tag = Poly1305.generate_tag(
                                stream(key[:32], seq, 0, bytes(32)), header + ct
                            )
                            sealed = header + ct + tag
                        rows.append(
                            " ".join(
                                [
                                    name,
                                    str(epoch),
                                    direction,
                                    cipher,
                                    str(seq),
                                    k.hex(),
                                    h.hex(),
                                    sid.hex(),
                                    body.hex(),
                                    sealed.hex(),
                                ]
                            )
                        )
    (Path(__file__).resolve().parents[1] / "kern/tests/m2_vectors.txt").write_text(
        "\n".join(rows) + "\n", encoding="ascii"
    )


if __name__ == "__main__":
    main()
