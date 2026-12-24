"""Isolated test-only OpenSSH agent in WSL. No user agent or device is used."""
import os
from pathlib import Path
import socket
import subprocess as sp
import sys
import tempfile
import time


def read(stream, n):
    buf = bytearray()
    while len(buf) < n:
        data = stream.read(n - len(buf))
        if not data:
            raise EOFError("Short agent frame")
        buf.extend(data)
    return bytes(buf)


def frame(stream):
    header = read(stream, 4)
    size = int.from_bytes(header, "big")
    if not 0 < size < 16384:
        raise ValueError("Invalid fixture frame")
    return header + read(stream, size)


def serve(provider):
    if provider.name != "sk-dummy.so" or os.geteuid() == 0:
        raise ValueError("Run as a test user with the OpenSSH regression provider")
    with tempfile.TemporaryDirectory() as work:
        address = str(Path(work) / "agent")
        env = dict(os.environ, SSH_AUTH_SOCK=address, SSH_SK_PROVIDER=str(provider),
                   SSH_ASKPASS_REQUIRE="never")
        with sp.Popen(["ssh-agent", "-D", "-a", address, "-P", str(provider)], cwd=work, env=env,
                      stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL) as agent:
            try:
                for _ in range(100):
                    if Path(address).exists():
                        break
                    time.sleep(.025)
                for name, options in [
                    ("rsa", ["-t", "rsa", "-b", "3072"]),
                    ("ecdsa", ["-t", "ecdsa-sk", "-w", str(provider), "-O", "verify-required",
                               "-O", "application=ssh:hotstone"]),
                ]:
                    for command in (["ssh-keygen", "-q", "-N", "", "-f", name, *options],
                                    ["ssh-add", "-q", name]):
                        sp.run(command, cwd=work, check=True, env=env, stdin=sp.DEVNULL, timeout=15)
                    print(" ".join((Path(work) / (name + ".pub")).read_text().split()[:2]), flush=True)
                for _ in range(3):
                    packet = frame(sys.stdin.buffer)
                    if packet[4] != 13:
                        raise ValueError("Only test signature requests expected")
                    with socket.socket(socket.AF_UNIX) as s:
                        s.settimeout(10)
                        s.connect(address)
                        s.sendall(packet)
                        with s.makefile("rb") as response:
                            sys.stdout.buffer.write(frame(response))
                            sys.stdout.buffer.flush()
            finally:
                agent.terminate()
                agent.wait(timeout=5)


if __name__ == "__main__":
    serve(Path(sys.argv[1]).resolve(strict=True))
