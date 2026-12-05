"""P45/P46: drive both C ABIs with ssh-keygen files; verify signatures with OpenSSH."""

import argparse
import base64
import ctypes as C
import hashlib
import os
import struct
import subprocess
import tempfile
from pathlib import Path

from sdk_paths import current_sdk


def field(data):
    return struct.pack(">I", len(data)) + data


def armor(blob):
    return (b"-----BEGIN OPENSSH PRIVATE KEY-----\n" + base64.encodebytes(blob)
            + b"-----END OPENSSH PRIVATE KEY-----\n")


def check_role(lib, role, work):
    load = getattr(lib, f"libsshHS_{role}_key_import")
    sign = getattr(lib, f"libsshHS_{role}_key_sign")
    free = getattr(lib, f"libsshHS_{role}_key_free")
    load.argtypes = [C.c_char_p, C.c_size_t, C.c_char_p, C.c_size_t, C.c_uint32,
                     C.POINTER(C.c_void_p), C.POINTER(C.c_ubyte)]
    sign.argtypes = [C.c_void_p, C.c_char_p, C.c_size_t, C.POINTER(C.c_ubyte)]
    free.argtypes = [C.c_void_p]
    free.restype = None

    def import_key(file, password, rounds, expected):
        public = (C.c_ubyte * 32)(*([0xA5] * 32))
        handle = C.c_void_p()
        rc = load(file, len(file), password, len(password), rounds, C.byref(handle), public)
        assert rc == expected, (role, rc, expected)
        if expected != 0:
            assert not handle.value and bytes(public) == b"\xa5" * 32
        return handle, bytes(public)

    for name, password, limit in [("plain", b"", 0), ("locked", b"fixture", 5)]:
        file = (work / name).read_bytes().replace(b"\r\n", b"\n")
        # Exercise both OpenSSH line-ending conventions, and blank lines around the armor.
        for variant in (file + b"\n\n", b"\n" + file, file.replace(b"\n", b"\r\n") + b"\r\n \r\n"):
            extra, _ = import_key(variant, password, limit, 0)
            free(extra)
        if name == "locked":
            file = file.replace(b"\n", b"\r\n")
        handle, public = import_key(file, password, limit, 0)
        try:
            public_line = (work / (name + ".pub")).read_bytes().split()
            key_blob = base64.b64decode(public_line[1])
            assert key_blob == field(b"ssh-ed25519") + field(public)
            message = b"HotStone key import test\x00"
            metadata = field(b"hotstone-test") + field(b"") + field(b"sha512")
            challenge = b"SSHSIG" + metadata + field(hashlib.sha512(message).digest())
            signature = (C.c_ubyte * 64)()
            assert sign(handle, challenge, len(challenge), signature) == 0
            packet = (b"SSHSIG" + struct.pack(">I", 1) + field(key_blob) + metadata
                      + field(field(b"ssh-ed25519") + field(bytes(signature))))
            (work / "test.sig").write_bytes(b"-----BEGIN SSH SIGNATURE-----\n"
                + base64.encodebytes(packet) + b"-----END SSH SIGNATURE-----\n")
            (work / "allowed").write_bytes(b"fixture " + b" ".join(public_line[:2]) + b"\n")
            subprocess.run(["ssh-keygen", "-Y", "verify", "-I", "fixture", "-n", "hotstone-test",
                            "-f", "allowed", "-s", "test.sig"], cwd=work, input=message,
                           check=True, stdout=subprocess.DEVNULL, timeout=10)
        finally:
            free(handle)
    locked = (work / "locked").read_bytes()
    import_key(locked, b"wrong", 0, -13)
    import_key(locked, b"", 0, -13)
    import_key(locked, b"fixture", 4, -14)
    import_key(locked, b"fixture", 257, -14)
    encrypted_blob = base64.b64decode(b"".join(locked.splitlines()[1:-1]))
    prefix = b"openssh-key-v1\0" + field(b"aes256-ctr") + field(b"bcrypt")
    assert encrypted_blob.startswith(prefix)
    offset = len(prefix)
    options_size = struct.unpack_from(">I", encrypted_blob, offset)[0]
    envelope = encrypted_blob[offset + 4 + options_size:]
    for salt, rounds in [(b"s" * 16, 65), (b"s" * 65, 5)]:
        options = field(salt) + struct.pack(">I", rounds)
        import_key(armor(prefix + field(options) + envelope), b"fixture", 0, -14)
    import_key(b"x" * 16385, b"", 0, -14)
    import_key(locked, b"x" * 16385, 0, -14)
    import_key((work / "othercipher").read_bytes(), b"fixture", 0, -12)
    import_key((work / "plain.pub").read_bytes(), b"", 0, -12)
    plain = (work / "plain").read_bytes()
    blob = base64.b64decode(b"".join(plain.splitlines()[1:-1]))
    outer = base64.b64decode((work / "plain.pub").read_bytes().split()[1])
    start = blob.index(outer) + len(outer) - 1
    inconsistent = blob[:start] + bytes([blob[start] ^ 1]) + blob[start + 1:]
    import_key(armor(inconsistent), b"", 0, -12)
    free(None)
    print(f"{role}: P45 public keys and OpenSSH-verified signatures OK; P46 limits and errors OK")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--libdir", type=Path, help="directory with both installed shared libraries")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="hotstone-import-") as tmp:
        work = Path(tmp)
        for name, password, extra in [("plain", "", []), ("locked", "fixture", []),
                                      ("othercipher", "fixture", ["-Z", "aes256-cbc"])]:
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-a", "5", "-N", password,
                            *extra, "-f", name], cwd=work, check=True, timeout=10)
        for role, folder in [("client", "Client Bibiliothek"), ("server", "Server Bibliothek")]:
            sdk = current_sdk(folder)
            if os.name == "nt":
                path = (args.libdir or sdk / "windows-x64/bin") / f"sshhs_{role}.dll"
            else:
                path = (args.libdir or sdk / "linux-x64/lib") / f"libsshhs_{role}.so"
            check_role(C.CDLL(str(path.resolve(strict=True))), role, work)


if __name__ == "__main__":
    main()
