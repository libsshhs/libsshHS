"""M4 SFTP baseline. Run on Linux, also with --windows from WSL or --installed on Debian."""
import argparse
import ctypes as C
import functools
import getpass
import hashlib
import json
import math
import os
import platform
import shlex
import shutil
import socket
import statistics
import struct
import subprocess as sp
import sys
import tempfile
import time
from pathlib import Path

from m3_host_identity import listening
from m4_directory_cancel import packet
from m4_directory_cancel import worker as directory_worker
from m4_parallel_exec import ROOT, child, host_identity, winpath
from sdk_paths import m0
from sftp_client import field, open_file, read_at, request, status
from sftp_client import worker as client_worker

SCRIPT = Path(__file__).resolve()
MIB = 1024 * 1024
BLOCK = 32768
DELAYS_MS = (0, 2)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def peak_bytes(pid):
    if os.name != "nt":
        rows = Path(f"/proc/{pid}/status").read_text().splitlines()
        return int(next(row.split()[1] for row in rows if row.startswith("VmHWM:"))) * 1024

    from ctypes import wintypes as W
    class Counters(C.Structure):
        _fields_ = [("cb", W.DWORD), ("faults", W.DWORD)] + [
            (name, C.c_size_t) for name in ("peak_ws", "ws", "peak_paged", "paged",
                                            "peak_nonpaged", "nonpaged", "pagefile", "peak_pagefile")]
    kernel = C.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.argtypes = [W.DWORD, W.BOOL, W.DWORD]
    kernel.OpenProcess.restype = W.HANDLE
    kernel.K32GetProcessMemoryInfo.argtypes = [W.HANDLE, C.POINTER(Counters), W.DWORD]
    kernel.K32GetProcessMemoryInfo.restype = W.BOOL
    kernel.CloseHandle.argtypes = [W.HANDLE]
    handle = kernel.OpenProcess(0x410, False, pid)  # QUERY_INFORMATION | VM_READ
    if not handle:
        raise C.WinError(C.get_last_error())
    try:
        data = Counters(cb=C.sizeof(Counters))
        if not kernel.K32GetProcessMemoryInfo(handle, C.byref(data), data.cb):
            raise C.WinError(C.get_last_error())
        return data.peak_ws
    finally:
        kernel.CloseHandle(handle)


def transfers(folder, size, expected, result):
    # First response fences SSH authentication and SFTP version negotiation out of both timers.
    yield from request(17, field(b"."), 105)
    start = time.perf_counter_ns()
    handle = yield from open_file(b"payload.bin", 2 | 8 | 16)
    with (folder / "source.bin").open("rb") as source:
        for offset in range(0, size, BLOCK):
            block = source.read(BLOCK)
            assert len(block) == BLOCK
            yield from status(6, handle + struct.pack(">Q", offset) + field(block))
    yield from status(4, handle)
    result["upload_ns"] = time.perf_counter_ns() - start

    start = time.perf_counter_ns()
    handle = yield from open_file(b"payload.bin", 1)
    attrs = yield from request(8, handle, 105)
    flags, actual = struct.unpack_from(">IQ", attrs)
    assert flags & 1 and actual == size
    destination = folder / "download.bin"
    with destination.open("wb") as target:
        for offset in range(0, size, BLOCK):
            target.write((yield from read_at(handle, offset, BLOCK)))
    yield from status(4, handle)
    result["download_ns"] = time.perf_counter_ns() - start
    assert destination.stat().st_size == size and digest(destination) == expected


def relay(directory, delay_ms):
    # Both peer profiles run the very same OpenSSH SFTP backend and framing path.
    with child(["/usr/lib/openssh/sftp-server", "-d", directory], stdin=sp.PIPE, stdout=sp.PIPE) as backend:
        while frame := packet(sys.stdin.buffer):
            backend.stdin.write(frame)
            backend.stdin.flush()
            answer = packet(backend.stdout)
            if not answer:
                raise EOFError("OpenSSH SFTP backend closed early")
            if delay_ms and frame[4] in (5, 6, 12):
                time.sleep(delay_ms / 1000)
            sys.stdout.buffer.write(answer)
            sys.stdout.buffer.flush()


def probe_socket_option():
    """Run the same packaged adapter with either the default or TCP_NODELAY on its accepted socket."""
    import runpy

    setting = sys.argv[2]
    sys.argv = sys.argv[3:]
    sys.path[0] = str(Path(sys.argv[0]).resolve().parent)
    original_accept = socket.socket.accept

    def accept(listener):
        peer, address = original_accept(listener)
        assert peer.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY) == 0
        if setting == "server-nodelay":
            peer.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        return peer, address

    socket.socket.accept = accept
    runpy.run_path(sys.argv[0], run_name="__main__")


def measure_server(config, folder, delay_ms, operations, result, role):
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        port = str(reserve.getsockname()[1])
    launch = [sys.executable, "-B"]
    if role != "server":
        launch += [str(SCRIPT), "--probe-socket", role]
    command = [*launch, config["server_example"], "--library", config["server_lib"],
               "--host-key", "host", "--public-key", "user.pub", "--sftp-root", "share", "--port", port]
    reference = ["ssh", "-F", "none", "-T", "-p", port, "-i", "user", "-o", "BatchMode=yes",
                 "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "StrictHostKeyChecking=yes",
                 "-o", "HostKeyAlias=hs-measure", "-o", "UserKnownHostsFile=known_hosts",
                 "-o", "GlobalKnownHostsFile=none", "-s", "hotstone@127.0.0.1", "sftp"]
    with listening(command, folder) as (server, _), child(reference, cwd=folder, stdin=sp.PIPE, stdout=sp.PIPE) as peer:
        peer.stdin.write(field(b"\x01" + struct.pack(">I", 3)))
        peer.stdin.flush()
        assert packet(peer.stdout)[4:9] == b"\x02\x00\x00\x00\x03"
        operation = next(operations)
        sequence = 0
        while operation is not None:
            op, args = operation
            sequence += 1
            if delay_ms and op in (5, 6):
                time.sleep(delay_ms / 1000)
            peer.stdin.write(field(struct.pack(">BI", op, sequence) + args))
            peer.stdin.flush()
            response = packet(peer.stdout)[4:]
            assert len(response) >= 5 and int.from_bytes(response[1:5], "big") == sequence
            try:
                operation = operations.send(response)
            except StopIteration:
                operation = None
        result["peak_bytes"] = peak_bytes(server.pid)
        peer.stdin.close()
        assert peer.wait(timeout=10) == 0 and server.wait(timeout=10) == 0


def sample(role, config_path, delay_ms):
    cfg = json.loads(Path(config_path).read_text(encoding="utf-8"))
    folder = Path(cfg["folder"])
    result = {}
    if role == "cancel":
        result["cancel_ns"] = directory_worker(folder, cfg["account"], "openssh",
                                               Path(cfg["client_lib"]), Path(cfg["session_example"]))
    else:
        operations = transfers(folder, cfg["size"], cfg["sha256"], result)
        if role.startswith("server"):
            measure_server(cfg, folder, delay_ms, operations, result, role)
        else:
            client_worker(folder, cfg["account"], Path(cfg["client_lib"]), Path(cfg["client_example"]), operations)
    if not role.startswith("server"):
        result["peak_bytes"] = peak_bytes(os.getpid())
    print(json.dumps(result), file=sys.stderr, flush=True)  # stdout is the client's SSH transport.


def artifacts(version, windows, installed):
    if installed:
        libs = Path("/usr/lib/x86_64-linux-gnu")
        samples = Path("/usr/share/doc/libsshhs-client-dev/examples")
        return {
            "client_lib": libs / "libsshhs_client.so.1", "server_lib": libs / "libsshhs_server.so.1",
            "client_example": samples / "hotstone-sk-client.py", "session_example": samples / "hotstone-session.py",
            "server_example": Path("/usr/bin/hotstone-testserver"), "header": Path("/usr/include/libsshhs/client/libsshHS.h"),
        }
    plat = "windows-x64" if windows else "linux-x64"
    sub = Path("paket") / m0.sdk_milestone(version) / plat
    client, server = ROOT / "Client Bibiliothek" / sub, ROOT / "Server Bibliothek" / sub
    return {
        "client_lib": client / ("bin/sshhs_client.dll" if windows else "lib/libsshhs_client.so.1"),
        "server_lib": server / ("bin/sshhs_server.dll" if windows else "lib/libsshhs_server.so.1"),
        "client_example": client / "beispiel/hotstone-sk-client.py", "session_example": client / "beispiel/hotstone-session.py",
        "server_example": server / ("bin" if windows else "beispiel") / "hotstone-testserver.py", "header": client / "include/libsshHS.h",
    }


def one_run(role, command, folder, delay_ms, account):
    if role.startswith("server"):
        proc = sp.run(command, capture_output=True, timeout=100, check=False)
        detail = ""
    else:
        handler = shlex.join([sys.executable, "-B", str(SCRIPT), "--relay", str(folder / "peer"), str(delay_ms)])
        conf = folder / "sshd_config"
        conf.write_text(f"HostKey {folder}/host\nAuthorizedKeysFile {folder}/user.pub\nAllowUsers {account}\n"
                        "AuthenticationMethods publickey\nPermitRootLogin no\nPermitUserRC no\nDisableForwarding yes\n"
                        f"PrintMotd no\nLogLevel ERROR\nSubsystem sftp {handler}\n")
        log = folder / "sshd.log"
        with log.open("wb") as stderr, child(["/usr/sbin/sshd", "-i", "-e", "-f", conf],
                                             stdin=sp.PIPE, stdout=sp.PIPE, stderr=stderr) as daemon:
            proc = sp.run(command, stdin=daemon.stdout, stdout=daemon.stdin, stderr=sp.PIPE, timeout=100, check=False)
        detail = log.read_text(errors="replace")
    if proc.returncode:
        raise RuntimeError(f"{role} worker exited {proc.returncode}: {proc.stderr.decode(errors='replace')}\n{detail}")
    return json.loads(proc.stderr.splitlines()[-1])


def summarize(rows, size):
    summary = []
    for version, role, delay in sorted({(r["version"], r["role"], r["delay_ms"]) for r in rows}):
        group = [r for r in rows if (r["version"], r["role"], r["delay_ms"]) == (version, role, delay) and r["repeat"] > 0]
        def distribution(values):
            values = sorted(values)
            return {"min": values[0], "median": statistics.median(values), "max": values[-1],
                    "p95": values[math.ceil(.95 * len(values)) - 1]}
        result = {"version": version, "role": role, "delay_ms": delay, "n": len(group),
                  "peak_mib": distribution(r["peak_bytes"] / MIB for r in group)}
        if role == "cancel":
            result["cancel_ms"] = distribution(r["cancel_ns"] / 1e6 for r in group)
        else:
            for direction in ("upload", "download"):
                result[direction + "_mib_s"] = distribution(size / MIB * 1e9 / r[direction + "_ns"] for r in group)
        summary.append(result)
    return summary


def run(options):
    windows = options.windows
    native = functools.cache(winpath) if windows else str
    python = "python.exe" if windows else sys.executable
    account = getpass.getuser()
    if windows:
        os.environ["PYTHONPATH"] = str(ROOT / "build/m3/python")
        os.environ["WSLENV"] = "PYTHONPATH/p:" + os.environ.get("WSLENV", "")
    if options.installed and len(options.versions) != 1:
        raise ValueError("--installed needs the one version installed in this test system")
    if min(options.repeats, options.cancel_repeats, options.mib) < 1:
        raise ValueError("Repetition counts and file size must be positive")
    with tempfile.TemporaryDirectory(prefix=".hs-m4-measure-", dir=Path.home()) as tmp:
        work = Path(tmp)
        for name in ("host", "user"):
            sp.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", work / name], check=True, timeout=10)
        peer = work / "peer"
        (peer / "large").mkdir(parents=True)
        (peer / "small").mkdir()
        (peer / "small/second-list-marker").touch()
        for i in range(1536):
            (peer / "large" / f"entry-{i:04}").touch()
        with host_identity(work, windows) as host:
            folder = host.parent
            if windows:
                for name in ("user", "user.pub", "host.pub"):
                    shutil.copyfile(work / name, folder / name)
            (folder / "share").mkdir()
            (folder / "known_hosts").write_bytes(b"hs-measure " + (work / "host.pub").read_bytes())
            source = folder / "source.bin"
            size = options.mib * MIB
            with source.open("wb") as f:
                for i in range(size // BLOCK):
                    f.write(hashlib.shake_256(b"libsshHS M4 SFTP v1" + struct.pack(">Q", i)).digest(BLOCK))
            expected = digest(source)
            cases, rows, builds, server_examples = [], [], {}, {}
            for version in options.versions:
                paths = artifacts(version, windows, options.installed)
                if options.server_example:
                    paths["server_example"] = options.server_example.resolve(strict=True)
                header = paths.pop("header").read_text()
                assert f'#define LIBSSHHS_VERSION "{version}"' in header
                directory = "libsshHS_client_add_directory_channel(" in header
                builds[version] = {role: digest(paths[role + "_lib"]) for role in ("client", "server")}
                server_examples[version] = digest(paths["server_example"])
                config = {k: native(v) for k, v in paths.items()}
                config.update(folder=native(folder), account=account, sha256=expected, size=size)
                cfg = folder / (version + ".json")
                cfg.write_text(json.dumps(config), encoding="utf-8")
                roles = ("client", "server", "cancel") if directory else ("client", "server")
                if options.server_tcp_probe:
                    roles = ("server-default", "server-nodelay")
                elif options.server_example or options.server_only:
                    roles = ("server",)
                for role in roles:
                    for delay in ((0,) if options.server_tcp_probe else DELAYS_MS):
                        cases.append((version, role, delay, native(cfg)))
            has_cancel = any(case[1] == "cancel" for case in cases)
            last_repeat = max(options.repeats, options.cancel_repeats if has_cancel else 0)
            for repeat in range(1 + last_repeat):
                # Alternate execution order to spread cache and machine-load effects across versions.
                for version, role, delay, cfg in (reversed(cases) if repeat % 2 else cases):
                    if repeat > (options.cancel_repeats if role == "cancel" else options.repeats):
                        continue
                    command = [python, "-B", native(SCRIPT), "--sample", role, cfg, str(delay)]
                    row = one_run(role, command, work, delay, account)
                    if role != "cancel":
                        uploaded = (peer if role == "client" else folder / "share") / "payload.bin"
                        assert uploaded.stat().st_size == size and digest(uploaded) == expected
                    rows.append(dict(version=version, role=role, delay_ms=delay, repeat=repeat, **row))
                if repeat in (0, options.repeats, options.cancel_repeats):
                    print(f"Completed repetition {repeat}, {len(rows)} recorded samples including warmups", flush=True)
    cpu = next(row.split(":", 1)[1].strip() for row in Path("/proc/cpuinfo").read_text().splitlines() if row.startswith("model name"))
    release = platform.freedesktop_os_release()["PRETTY_NAME"]
    reference = ["ssh.exe" if windows else "ssh", "-V"]
    report = {
        "platform": "windows-x64" if windows else release, "reference_system": release, "cpu": cpu,
        "native_python": sp.check_output([python, "--version"], text=True).strip(),
        "client_peer": sp.run(["/usr/sbin/sshd", "-V"], capture_output=True, text=True, check=True).stderr.strip(),
        "server_peer": sp.run(reference, capture_output=True, text=True, check=True).stderr.strip(),
        "libraries_sha256": builds, "server_examples_sha256": server_examples,
        "file_sha256": expected, "file_bytes": size, "block_bytes": BLOCK,
        "transfer_depth": 1, "directory_depth": 4, "directory_entries": 1536, "directory_window_bytes": 1024,
        "warmup_repeat": 0, "rows": rows, "summary": summarize(rows, size),
    }
    options.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    if sys.argv[1:2] == ["--relay"]:
        relay(sys.argv[2], int(sys.argv[3]))
    elif sys.argv[1:2] == ["--sample"]:
        sample(sys.argv[2], sys.argv[3], int(sys.argv[4]))
    elif sys.argv[1:2] == ["--probe-socket"]:
        probe_socket_option()
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        target = parser.add_mutually_exclusive_group()
        target.add_argument("--windows", action="store_true", help="drive the native Windows SDKs from WSL")
        target.add_argument("--installed", action="store_true", help="use installed Debian paths")
        variant = parser.add_mutually_exclusive_group()
        variant.add_argument("--server-tcp-probe", action="store_true",
                             help="compare default and TCP_NODELAY on the example server's accepted socket")
        variant.add_argument("--server-example", type=Path,
                             help="measure only this server adapter against the specified library versions")
        variant.add_argument("--server-only", action="store_true",
                             help="compare only the packaged server adapter of each specified version")
        parser.add_argument("--versions", nargs="+", default=["0.10.0-rc.5", "0.11.0-dev.3"])
        parser.add_argument("--mib", type=int, default=4)
        parser.add_argument("--repeats", type=int, default=7)
        parser.add_argument("--cancel-repeats", type=int, default=20)
        parser.add_argument("--output", type=Path, required=True)
        run(parser.parse_args())
