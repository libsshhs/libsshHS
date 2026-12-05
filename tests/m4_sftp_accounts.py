"""P27: simultaneous OpenSSH SFTP accounts, account policy and native handle lifetime."""
import argparse
import os
import select
import shlex
import shutil
import struct
import subprocess as sp
import sys
import tempfile
import time
from pathlib import Path

from m3_host_identity import listening
from m4_account_sessions import send
from m4_parallel_exec import ROOT, child, host_identity, sdk, winpath
from sftp_client import field


def wait_for(predicate):
    deadline = time.monotonic() + 8
    while not predicate():
        if time.monotonic() >= deadline:
            raise TimeoutError("SFTP operation did not complete")
        time.sleep(.025)


def batch_clients(work, options):
    def command(key, user):
        return ["sftp", "-F", "none", "-b", "-", *options, "-i", str(work / key), f"{user}@127.0.0.1"]

    with child(command("reader", "hotstone"), cwd=work, stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.PIPE) as reader, \
         child(command("writer", "editor"), cwd=work, stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.PIPE) as writer:
        send(reader, b"ls\nget common.txt from-reader\n-put source forbidden\n-get writer-only outside\npwd\n")
        send(writer, b"ls\nget common.txt from-writer\nput source uploaded\nget uploaded roundtrip\n")
        wait_for(lambda: (work / "from-reader").is_file() and (work / "roundtrip").is_file()
                 and (work / "roundtrip").read_bytes() == (work / "source").read_bytes())
        assert reader.poll() is None and writer.poll() is None
        out, err = reader.communicate(b"bye\n", timeout=8)
        assert reader.returncode == 0 and b"reader-only" in out and b"writer-only" not in out.split(b"sftp> get")[0], out
        assert b"Permission denied" in err and b"writer-only" in err, err
        out, err = writer.communicate(b"get common.txt writer-survived\nbye\n", timeout=8)
        assert writer.returncode == 0 and b"writer-only" in out and b"reader-only" not in out, (out, err)
    assert (work / "from-reader").read_bytes() == b"reader root"
    assert (work / "from-writer").read_bytes() == (work / "writer-survived").read_bytes() == b"writer root"
    assert not (work / "outside").exists()


def recv_exact(pipe, size):
    data = bytearray()
    while len(data) < size:
        assert select.select([pipe], [], [], 6)[0], "SFTP reply timed out"
        part = os.read(pipe.fileno(), size - len(data))
        assert part, "early EOF"
        data.extend(part)
    return bytes(data)


class Wire:
    """Standard v3 requests allow us to retain two open handles across disconnect."""

    def __init__(self, process):
        self.proc = process
        self.ident = 0
        version = self.exchange(b"\x01" + struct.pack(">I", 3))
        assert version[:5] == b"\x02\0\0\0\x03"

    def exchange(self, body):
        send(self.proc, field(body))
        size = int.from_bytes(recv_exact(self.proc.stdout, 4), "big")
        assert 5 <= size <= 256 * 1024
        return recv_exact(self.proc.stdout, size)

    def request(self, op, args, expected):
        self.ident += 1
        reply = self.exchange(struct.pack(">BI", op, self.ident) + args)
        assert struct.unpack_from(">BI", reply) == (expected, self.ident), reply
        return reply[5:]

    def status(self, op, args, expected):
        data = self.request(op, args, 101)
        assert int.from_bytes(data[:4], "big") == expected, data


def file_operations(reader, writer, roots, windows):
    packed = lambda value: struct.pack(">I", value)
    directory, original, moved = map(field, (b"new-dir", b"new-dir/file", b"moved"))
    attrs = packed(0)
    times = (1700000100, 1700000200)
    writer.status(14, directory + attrs, 0)
    handle = writer.request(3, original + struct.pack(">II", 42, 0), 102)
    writer.status(6, handle + bytes(8) + field(b"12345678"), 0)
    writer.status(10, handle + struct.pack(">IQ", 1, 4), 0)
    writer.status(4, handle, 0)
    writer.status(9, original + struct.pack(">III", 8, *times), 0)
    on_disk = roots / "writer/new-dir/file"
    assert int(on_disk.stat().st_mtime) == times[1] and on_disk.read_bytes() == b"1234"
    mode = 0o444 if windows else 0o640
    writer.status(9, original + struct.pack(">II", 4, mode), 0)
    observed = int(sp.check_output(["python.exe", "-c", "import os,sys; print(os.stat(sys.argv[1]).st_mode & 511)",
                                    winpath(on_disk)])) if windows else on_disk.stat().st_mode & 0o777
    assert observed == mode, (observed, mode)
    writer.status(9, original + struct.pack(">II", 4, 0o666 if windows else 0o600), 0)
    writer.status(9, original + struct.pack(">IQII", 3, 0, 0, 0), 8)
    assert on_disk.stat().st_size == 4
    writer.status(18, original + field(b"common.txt"), 4)
    assert (roots / "writer/common.txt").read_bytes() == b"writer root"
    writer.status(18, original + moved, 0)
    writer.status(15, directory, 0)
    writer.status(9, moved + struct.pack(">IQ", 1, 2), 0)
    assert (roots / "writer/moved").read_bytes() == b"12"
    for op, args in [(14, directory + attrs), (13, field(b"probe")), (15, field(b"held-dir")),
                     (18, field(b"probe") + moved), (9, field(b"probe") + struct.pack(">IQ", 1, 0))]:
        reader.status(op, args, 3)
    for op, args in [(14, field(b"../other") + attrs), (13, field(b"../reader/probe")),
                     (15, field(b"/")), (18, moved + field(b"../other")),
                     (9, field(b"/") + struct.pack(">II", 4, 0o700))]:
        writer.status(op, args, 3)
    writer.status(13, moved, 0)
    assert not (roots / "writer/moved").exists() and not (roots / "writer/new-dir").exists()


def handles(work, roots, options, daemon, windows, metadata=False):
    def command(key, user):
        return ["ssh", "-F", "none", "-T", *options, "-i", str(work / key), "-s", f"{user}@127.0.0.1", "sftp"]

    paths = [roots / "reader/probe", roots / "reader/held-dir"]
    def held(path):
        if windows:
            # The NT backend denies delete sharing until its file/directory handle closes.
            moved = path.with_name(path.name + "-renamed")
            try:
                path.rename(moved)
            except PermissionError:
                return True
            moved.rename(path)
            return False
        refs = Path(f"/proc/{daemon.pid}/fd")
        return any(entry.resolve() == path for entry in refs.iterdir())

    with child(command("reader", "hotstone"), stdin=sp.PIPE, stdout=sp.PIPE) as r, \
         child(command("writer", "editor"), stdin=sp.PIPE, stdout=sp.PIPE) as w:
        reader, writer = Wire(r), Wire(w)
        if metadata:
            file_operations(reader, writer, roots, windows)
        reader.status(17, field(b"writer-only"), 2)
        read_flags = struct.pack(">II", 1, 0)
        rh = reader.request(3, field(b"probe") + read_flags, 102)
        dh = reader.request(11, field(b"held-dir"), 102)
        wh = writer.request(3, field(b"common.txt") + read_flags, 102)
        assert all(held(path) for path in paths)
        reader.status(6, rh + bytes(8) + field(b"denied"), 3)
        for flags in (2, 3, 6, 10, 18, 42):
            reader.status(3, field(b"probe") + struct.pack(">II", flags, 0), 3)
        writer.status(8, rh, 4)
        writer.status(12, dh, 4)
        reader.status(8, wh, 4)
        r.stdin.close()  # No SFTP CLOSE for either handle.
        assert r.wait(timeout=8) == 0
        wait_for(lambda: all(not held(path) for path in paths))
        assert writer.request(5, wh + struct.pack(">QI", 0, 64), 103) == field(b"writer root")
        writer.status(4, wh, 0)
        w.stdin.close()
        assert w.wait(timeout=8) == 0


def run(windows, metadata=False, server_example=None):
    if windows:
        os.environ["PYTHONPATH"] = str(ROOT / "build/m3/python")
        os.environ["WSLENV"] = "PYTHONPATH/p:" + os.environ.get("WSLENV", "")
    path = winpath if windows else str
    python = "python.exe" if windows else sys.executable
    directory = sdk("server", windows)
    example = server_example.resolve() if server_example else directory / ("bin" if windows else "examples") / "hotstone-testserver.py"
    library = directory / ("bin/sshhs_server.dll" if windows else "lib/libsshhs_server.so")
    with tempfile.TemporaryDirectory(prefix=".hs-p27-", dir=Path.home()) as tmp:
        work = Path(tmp)
        for name in ("host", "reader", "writer"):
            sp.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", work / name], check=True, timeout=8)
        (work / "known_hosts").write_text("hs-p27 " + (work / "host.pub").read_text())
        (work / "source").write_bytes(bytes(range(251)) * 219)
        with host_identity(work, windows) as host:
            roots = host.parent / "roots"
            for name in ("reader", "writer"):
                folder = roots / name
                folder.mkdir(parents=True)
                (folder / "common.txt").write_bytes((name + " root").encode())
                (folder / (name + "-only")).touch()
            (roots / "reader/probe").write_bytes(b"untouched")
            (roots / "reader/held-dir").mkdir()
            port = sp.check_output([python, "-c", "import socket; s=socket.socket(); s.bind(('127.0.0.1',0)); print(s.getsockname()[1])"], text=True).strip()
            options = ["-o", "Port=" + port, "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "BatchMode=yes",
                       "-o", "StrictHostKeyChecking=yes", "-o", "HostKeyAlias=hs-p27", "-o", "GlobalKnownHostsFile=none",
                       "-o", f"UserKnownHostsFile={work / 'known_hosts'}"]
            if windows:
                proxy = shutil.which("plink.exe") or "/mnt/c/Program Files/PuTTY/plink.exe"
                options += ["-o", "ProxyCommand=" + shlex.quote(proxy) + " -batch -raw -P %p 127.0.0.1"]
            cmd = [python, "-B", path(example), "--library", path(library), "--host-key", path(host), "--port", port,
                   "--public-key", path(work / "reader.pub"), "--sftp-root", path(roots / "reader"), "--sftp-read-only",
                   "--sftp-account", "editor", path(work / "writer.pub"), path(roots / "writer"), "rw",
                   "--completed-connections", "6"]
            with listening(cmd, work) as (daemon, _):
                batch_clients(work, options)
                handles(work, roots, options, daemon, windows, metadata)
                probe = ["sftp", "-F", "none", "-b", "-", *options, "-i", str(work / "reader"),
                         "hotstone@127.0.0.1"]
                sp.run(probe, cwd=work, input=b"get common.txt after-disconnect\nbye\n",
                       capture_output=True, timeout=10, check=True)
                assert (work / "after-disconnect").read_bytes() == b"reader root"
            assert (roots / "reader/probe").read_bytes() == b"untouched"
            assert not (roots / "reader/forbidden").exists() and not (roots / "reader/uploaded").exists()
            assert (roots / "writer/uploaded").read_bytes() == (work / "source").read_bytes()
        print(f"P27 {'Windows' if windows else 'Linux'}: two live OpenSSH SFTP accounts on one listener, "
              "isolated roots, read-only OPEN/WRITE denied, writer round trip, foreign handles rejected, "
              "file and directory handles released on disconnect while the other account continued, fresh login passed.")
        if metadata:
            print("A09: create directory, rename without replacement, remove, rmdir, SETSTAT/FSETSTAT, "
                  "sizes, times, modes, read-only account, root limits and unsupported attributes passed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--windows", action="store_true")
    parser.add_argument("--file-operations", action="store_true", help="also check the full writer adapter")
    parser.add_argument("--server-example", type=Path)
    args = parser.parse_args()
    run(args.windows, args.file_operations, args.server_example)
