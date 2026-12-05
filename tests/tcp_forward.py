"""TXT-FWD: OpenSSH remote forwarding with private loopback endpoints and a slow receiver."""

import argparse
import hashlib
import socket
import subprocess as sp
import sys
import tempfile
import threading
import time
from pathlib import Path

from m3_host_identity import listening


def port(family, address):
    with socket.socket(family) as sock:
        sock.bind((address, 0))
        return sock.getsockname()[1]


def received(sock):
    data = bytearray()
    while chunk := sock.recv(65536):
        data.extend(chunk)
    return data


def run(args):
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        for key in ("host", "user"):
            sp.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key], cwd=work, check=True, timeout=10)
        (work / "known_hosts").write_bytes(b"forward.test " + (work / "host.pub").read_bytes())
        payload = bytes(range(251)) * 17000
        ssh_port = port(socket.AF_INET, "127.0.0.1")
        for address, family in (("127.0.0.1", socket.AF_INET), ("::1", socket.AF_INET6)):
            bind_port = port(family, address)
            host = f"[{address}]" if family == socket.AF_INET6 else address
            server = [sys.executable, "-B", str(args.driver.resolve()), "--port", str(ssh_port),
                      "--remote-forward", "--host-key", "host", "--public-key", "user.pub", "--library", str(args.library.resolve())]
            with listening(server, work), socket.socket() as dest:
                dest.bind(("127.0.0.1", 0))
                dest.listen(1)
                dest.settimeout(15)
                target = dest.getsockname()[1]
                ssh = ["ssh", "-F", "none", "-vNT", "-p", str(ssh_port), "-i", "user", "-o", "BatchMode=yes",
                       "-o", "HostKeyAlias=forward.test", "-o", "UserKnownHostsFile=known_hosts", "-o", "GlobalKnownHostsFile=none",
                       "-o", "StrictHostKeyChecking=yes", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
                       "-o", "ExitOnForwardFailure=yes", "-R"]
                if family == socket.AF_INET:
                    denied = sp.run([*ssh, f"0.0.0.0:0:127.0.0.1:{target}", "hotstone@127.0.0.1"],
                                    cwd=work, capture_output=True, timeout=8, check=False)
                    assert denied.returncode != 0 and b"remote port forwarding failed" in denied.stderr.lower(), denied.stderr
                remote = f"{host}:{bind_port}:127.0.0.1:{target}"
                with (work / "client.log").open("wb") as log, sp.Popen([*ssh, remote, "hotstone@127.0.0.1"],
                        cwd=work, stdout=sp.DEVNULL, stderr=log) as master:
                    try:
                        for _ in range(160):
                            trace = (work / "client.log").read_bytes()
                            if b"remote forward success" in trace:
                                break
                            assert master.poll() is None, trace[-700:]
                            time.sleep(0.025)
                        else:
                            raise AssertionError(trace[-700:])
                        digest = []
                        def consume(digest=digest):
                            conn, _ = dest.accept()
                            with conn:
                                conn.settimeout(15)
                                time.sleep(0.2)
                                digest.append(hashlib.sha256(received(conn)).digest())
                                conn.sendall(payload)
                        reader = threading.Thread(target=consume, daemon=True)
                        reader.start()
                        with socket.socket(family) as source:
                            source.settimeout(18)
                            source.connect((address, bind_port))
                            source.sendall(payload)
                            source.shutdown(socket.SHUT_WR)
                            time.sleep(0.2)
                            assert hashlib.sha256(received(source)).digest() == hashlib.sha256(payload).digest()
                        reader.join(4)
                        assert digest == [hashlib.sha256(payload).digest()]
                        print(f"TXT-FWD {sys.platform} {address} {len(payload)} bytes in each direction passed", flush=True)
                    finally:
                        master.terminate()
                        master.wait(timeout=5)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--library", type=Path, required=True)
    parser.add_argument("--driver", type=Path, default=Path(__file__).resolve().parents[1] /
                        "Server Bibliothek/beispiel/hotstone-testserver.py")
    run(parser.parse_args())
