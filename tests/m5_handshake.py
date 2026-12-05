"""P67: measure SSH identification to NEWKEYS in both directions and peer-confirmed login."""
import argparse
import contextlib
import getpass
import hashlib
import json
import math
import os
import shutil
import socket
import statistics
import subprocess as sp
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from m4_parallel_exec import ROOT, child, sdk
from sdk_paths import generate, m0


class FirstExchange:
    def __init__(self):
        self.started = self.newkeys = None
        self.ident = False
        self.buffer = bytearray()

    def feed(self, chunk):
        if self.newkeys is not None:
            return
        stamp = time.perf_counter_ns()
        if self.started is None:
            self.started = stamp
        self.buffer.extend(chunk)
        if not self.ident:
            line, sep, rest = self.buffer.partition(b"\n")
            if not sep:
                return
            assert line.startswith(b"SSH-2.0-")
            self.buffer = rest
            self.ident = True
        while len(self.buffer) >= 5:
            size = int.from_bytes(self.buffer[:4], "big")
            assert 5 < size <= 262144
            if len(self.buffer) < 4 + size:
                break
            if self.buffer[5] == 21:
                self.newkeys = stamp
                self.buffer.clear()
                return
            del self.buffer[:4+size]


def pump(reader, writer, clock):
    try:
        while data := reader(65536):
            clock.feed(data)
            writer(data)
    except (BrokenPipeError, ConnectionResetError):
        pass


def run_case(work, keys, case, windows, ssh, sshd):
    for name in ("remote.stdout", "remote.stderr"):
        (work/name).unlink(missing_ok=True)
    def binary(role):
        return sdk(role, windows)/("bin" if windows else "examples")/(role+(".exe" if windows else ""))
    env = {**os.environ, "HS_M2":"1", "WSLENV":"HS_M2:" + os.environ.get("WSLENV","")}
    args = [getpass.getuser(), "hotstone-m1", "stdio", "host.pub.raw"]
    sides = [FirstExchange(), FirstExchange()]
    stamps = {}
    def diagnostic(stream, role):
        for line in stream:
            if b"Accepted publickey for " in line or b"Authenticated to " in line:
                stamps.setdefault(role,time.perf_counter_ns())
    with ThreadPoolExecutor(max_workers=4) as pool, contextlib.ExitStack() as stack:
        spawn = time.perf_counter_ns()
        server = stack.enter_context(child(
            [binary("server"), *args] if case == "hotstone-server" else [sshd, "-i", "-e", "-f", keys/"sshd_config"],
            cwd=work, env=env, stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.PIPE, bufsize=0))
        use_socket = case != "hotstone-client"
        traces = [pool.submit(diagnostic, server.stderr, "server")]
        if use_socket:
            listen = stack.enter_context(socket.socket())
            listen.bind(("127.0.0.1", 0))
            listen.listen(1)
            listen.settimeout(8)
            peer = stack.enter_context(child([ssh, "-F", "none", "-vT", "-n", "-p", str(listen.getsockname()[1]),
                "-i", keys/"user", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "BatchMode=yes",
                "-o", "HostKeyAlias=m5-bench", "-o", f"UserKnownHostsFile={keys/'known'}", "-o", "GlobalKnownHostsFile=none",
                "-o", "StrictHostKeyChecking=yes", getpass.getuser()+"@127.0.0.1", "hotstone-m1"],
                stdout=sp.PIPE, stderr=sp.PIPE))
            conn = stack.enter_context(listen.accept()[0])
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            read, write = conn.recv, conn.sendall
            traces.append(pool.submit(diagnostic, peer.stderr, "client"))
        else:
            peer = stack.enter_context(child([binary("client"), *args], cwd=work, env=env,
                                             stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.PIPE, bufsize=0))
            read, write = peer.stdout.read, peer.stdin.write
        def incoming():
            try: pump(read, server.stdin.write, sides[0])
            finally: server.stdin.close()
        def outgoing():
            try: pump(server.stdout.read, write, sides[1])
            finally:
                if use_socket:
                    try: conn.shutdown(socket.SHUT_WR)
                    except OSError: pass
                else:
                    peer.stdin.close()
        workers = [pool.submit(incoming), pool.submit(outgoing)]
        assert peer.wait(timeout=12) == 23
        server.wait(timeout=12)
        for task in workers + traces:
            task.result(timeout=3)
        if use_socket:
            assert peer.stdout.read() == b"M1-OUT\n"
        else:
            assert (work/"remote.stdout").read_bytes() == b"M1-OUT\n"
        first = min(s.started for s in sides)
        return dict(startup_ns=first-spawn, kex_ns=max(s.newkeys for s in sides)-first,
                    **{k+"_auth_ns":v-first for k,v in stamps.items()})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--windows", action="store_true")
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    ssh, sshd = args.reference/"ssh", args.reference/"sshd"
    rows = []
    with tempfile.TemporaryDirectory(dir=ROOT/"build/m5", prefix="hsbench-") as w, tempfile.TemporaryDirectory(dir=Path.home()) as k:
        work, keys = Path(w), Path(k)
        for name in ("host", "user"):
            generate(keys, name, "ssh-keygen")
            for suffix in (".seed", ".pub.raw"):
                shutil.copyfile(keys/(name+suffix), work/(name+suffix))
        (keys/"known").write_text("m5-bench " + (keys/"host.pub").read_text())
        (keys/"sshd_config").write_text(f"HostKey {keys}/host\nAuthorizedKeysFile {keys}/user.pub\nAllowUsers {getpass.getuser()}\n"
            "AuthenticationMethods publickey\nPermitRootLogin no\nPermitUserRC no\nPrintMotd no\nDisableForwarding yes\nLogLevel VERBOSE\n"
            "ForceCommand printf 'M1-OUT\\n'; exit 23\n")
        cases = ["openssh", "hotstone-client", "hotstone-server"]
        for run in range(21):
            for i in range(3):
                case = cases[(run+i)%3]
                row = run_case(work, keys, case, args.windows, ssh, sshd)
                required = {"server_auth_ns"} if case == "hotstone-client" else {"client_auth_ns"}
                assert required <= row.keys(), (case,row)
                rows.append(dict(case=case, repeat=run, **row))
    summary = {}
    for case in cases:
        group = [r for r in rows if r["case"] == case and r["repeat"]]
        summary[case] = {}
        for key in group[0].keys()-{"case","repeat"}:
            vals = sorted(r[key]/1e6 for r in group)
            summary[case][key] = {
                "p50_ms": statistics.median(vals),
                "p95_ms": vals[math.ceil(.95 * len(vals)) - 1],
                "min_ms": vals[0], "max_ms": vals[-1],
            }
    libraries = {}
    for role in ("client", "server"):
        filename = f"bin/sshhs_{role}.dll" if args.windows else f"lib/libsshhs_{role}.so"
        libraries[role] = hashlib.sha256((sdk(role,args.windows)/filename).read_bytes()).hexdigest()
    report = {
        "version": m0.source_version(), "platform": "Windows x64" if args.windows else "Ubuntu x86-64",
        "reference": sp.run([ssh, "-V"], capture_output=True, check=True, text=True).stderr.strip(),
        "libraries": libraries, "first_warmup": 0, "measured_repeats": 20,
        "summary": summary, "rows": rows,
    }
    args.out.write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
    print(json.dumps(summary))


if __name__ == "__main__":
    main()
