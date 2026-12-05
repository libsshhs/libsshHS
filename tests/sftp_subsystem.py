"""P23/P24 and root checks on the native SFTP server using a pinned OpenSSH client."""

import argparse
import errno
import hashlib
import io
import os
import runpy
import socket
import stat
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from m3_host_identity import listening
from sftp_fixtures import (
    FILES,
    LOW_GUARD,
    LOW_OFFSET,
    OFFSET,
    REGION,
    check_file,
    check_region,
    field,
    string,
)


def sparse_file(path, tail=b""):
    with path.open("xb") as f:
        if os.name == "nt":
            import ctypes as C
            import msvcrt
            from ctypes import wintypes as W
            ioctl = C.WinDLL("kernel32", use_last_error=True).DeviceIoControl
            ioctl.argtypes = [W.HANDLE, W.DWORD, C.c_void_p, W.DWORD, C.c_void_p, W.DWORD,
                              C.POINTER(W.DWORD), C.c_void_p]
            ioctl.restype = W.BOOL
            returned = W.DWORD()
            if not ioctl(msvcrt.get_osfhandle(f.fileno()), 0x900C4, None, 0, None, 0, C.byref(returned), None):
                raise C.WinError(C.get_last_error())  # FSCTL_SET_SPARSE on this test file
            assert os.stat(path).st_file_attributes & stat.FILE_ATTRIBUTE_SPARSE_FILE
        # Check the same seek/write mechanism on a small hole before using 4 GiB.
        f.seek(1024 * 1024)
        f.write(b"x")
        f.flush()
        assert allocated(path) < 1024 * 1024
        f.truncate(0)
        f.seek(LOW_OFFSET)
        f.write(LOW_GUARD)
        f.seek(OFFSET - 1)
        f.write(b"\0" + tail)


def allocated(path):
    if os.name != "nt":
        return path.stat().st_blocks * 512
    import ctypes as C
    from ctypes import wintypes as W
    size = C.WinDLL("kernel32", use_last_error=True).GetCompressedFileSizeW
    size.argtypes = [W.LPCWSTR, C.POINTER(W.DWORD)]
    size.restype = W.DWORD
    high = W.DWORD()
    C.set_last_error(0)
    low = size(str(path), C.byref(high))
    if low == 0xffffffff and C.get_last_error():
        raise C.WinError(C.get_last_error())
    return high.value << 32 | low


def roundtrip(work, options):
    batch = ["sftp", "-b", "-", *options, "hotstone@127.0.0.1"]
    commands = ["pwd", *(f"put {name}" for name in FILES), "ls -1",
                *(f"get {name} received-{name}" for name in FILES),
                "reput source-offset offset.bin", "reget offset.bin download-offset", "bye"]
    result = subprocess.run(batch, cwd=work, input=("\n".join(commands) + "\n").encode(),
                            capture_output=True, timeout=30, check=False)
    assert result.returncode == 0, (result.stdout, result.stderr)
    listing = {line.strip().removeprefix(b"./") for line in result.stdout.splitlines()}
    assert {name.encode() for name in FILES} <= listing, result.stdout


def error_statuses(work, options):
    # OpenSSH's batch UI translates status codes into localised messages.
    # Read the v3 codes directly on a second authenticated OpenSSH subsystem.
    init = b"\x01" + struct.pack(">I", 3)
    missing = b"\x03" + struct.pack(">I", 1) + field(b"missing.bin") + struct.pack(">II", 1, 0)
    denied = b"\x03" + struct.pack(">I", 2) + field(b"read-only.bin") + struct.pack(">II", 2, 0)
    peer = subprocess.run(["ssh", "-T", *options, "-s", "hotstone@127.0.0.1", "sftp"], cwd=work,
                          input=field(init) + field(missing) + field(denied), capture_output=True, timeout=12, check=False)
    assert peer.returncode == 0, peer.stderr
    stream = io.BytesIO(peer.stdout)
    assert string(stream)[:5] == b"\x02\x00\x00\x00\x03"
    replies = [struct.unpack_from(">BII", string(stream)) for _ in range(2)]
    assert sorted(replies) == [(101, 1, 2), (101, 2, 3)] and not stream.read(1), replies


def check_root_handle(adapter, work):
    original = work / "root-handle"
    moved = work / "renamed-root"
    original.mkdir()
    (original / "marker").write_bytes(b"first")
    root = adapter["Root"](original)
    try:
        if os.name == "nt":
            try:
                original.rename(moved)
            except PermissionError as exc:
                assert exc.winerror in (5, 32), exc
            else:
                raise AssertionError("Open root directory allowed a Windows rename")
            pinned = original
        else:
            original.rename(moved)
            original.mkdir()
            (original / "marker").write_bytes(b"second")
            pinned = moved
        with os.fdopen(root.file(b"marker", 1), "rb") as reader:
            assert reader.read() == b"first"
        with os.fdopen(root.file(b"new", 2 | 8 | 32), "wb") as writer:
            writer.write(b"pinned")
        assert (pinned / "new").read_bytes() == b"pinned"
        if pinned != original:
            assert not (original / "new").exists()
    finally:
        root.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    src = Path(__file__).resolve().parents[1] / "Server Bibliothek/beispiel"
    parser.add_argument("--driver", type=Path, default=src / "hotstone-testserver.py")
    parser.add_argument("--library", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        share = work / "share"
        share.mkdir()
        other = work / "separate"
        other.mkdir()
        (other / "original").write_bytes(b"fixture")
        if os.name == "nt":
            import _winapi
            _winapi.CreateJunction(str(other), str(share / "link"))
        else:
            (share / "link").symlink_to(other, target_is_directory=True)
        driver = args.driver.resolve()
        adapter_dir = Path("/usr/lib/hotstone-testserver") if driver == Path("/usr/bin/hotstone-testserver") else driver.parent
        adapter = runpy.run_path(str(adapter_dir / "sftp_root.py"))
        check_root_handle(adapter, work)
        root = adapter["Root"](share)
        try:
            for path, flags in [(b"link/original", 1), (b"link/new", 10), (b"../separate/original", 18)]:
                try:
                    fd = root.file(path, flags)
                except OSError as exc:
                    assert isinstance(exc, PermissionError) or exc.errno in (errno.ELOOP, errno.EXDEV) or (
                        os.name == "nt" and getattr(exc, "winerror", None) in (1920, 1921, 4390, 681)), exc
                else:
                    os.close(fd)
                    raise AssertionError("Unexpected root access")
            assert (other / "original").read_bytes() == b"fixture" and not (other / "new").exists()
        finally:
            root.close()
        for key in ("host", "user"):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key],
                           cwd=work, check=True, timeout=15)
        (work / "known_hosts").write_bytes(b"sftp.test " + (work / "host.pub").read_bytes())
        for name, content in FILES.items():
            (work / name).write_bytes(content)
        locked = share / "read-only.bin"
        locked.write_bytes(b"untouched")
        locked.chmod(0o400)
        sparse_file(work / "source-offset", REGION)
        sparse_file(share / "offset.bin")
        sparse_file(work / "download-offset")
        cmd = [sys.executable, "-B", str(driver), "--library", str(args.library.resolve()),
               "--public-key", "user.pub", "--host-key", "host", "--sftp-root", "share"]
        options = ["-F", "none", "-i", "user", "-o", "BatchMode=yes",
                   "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "StrictHostKeyChecking=yes",
                   "-o", "HostKeyAlias=sftp.test", "-o", "UserKnownHostsFile=known_hosts", "-o", "GlobalKnownHostsFile=none"]
        for exercise in (roundtrip, error_statuses):
            with socket.socket() as reserve:
                reserve.bind(("127.0.0.1", 0))
                port = str(reserve.getsockname()[1])
            with listening([*cmd, "--port", port], work) as (proc, _):
                exercise(work, [*options, "-o", "Port=" + port])
                assert proc.wait(timeout=8) == 0
        for name, content in FILES.items():
            check_file((share / name).read_bytes(), content)
            check_file((work / ("received-" + name)).read_bytes(), content)
        assert locked.read_bytes() == b"untouched"
        paths = (work / "source-offset", share / "offset.bin", work / "download-offset")
        for path in paths:
            check_region(path)
        sizes = [allocated(path) for path in paths]
        assert max(sizes) < 8 * 1024 * 1024, sizes
        print(f"P23 server: OpenSSH upload, download, listing and STATUS 2/3 passed. "
              f"Sizes and SHA-256: {[(len(b), hashlib.sha256(b).hexdigest()) for b in FILES.values()]}")
        print(f"P24 server: OpenSSH reput/reget at offset {OFFSET}, {len(REGION)} bytes verified, "
              f"64-bit size {OFFSET + len(REGION)}, low-offset guard intact. Allocated bytes (source/server/download): {sizes}.")
        print(f"TXT-SFTP {sys.platform} root checks passed")


if __name__ == "__main__":
    main()
