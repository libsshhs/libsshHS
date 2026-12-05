"""P28-P30, P56-P58, P74: both roles against OpenSSH with private echo endpoints."""
import contextlib
import getpass
import queue
import socket
import subprocess as sp
import sys
import tempfile
import threading
import time
from pathlib import Path

from m3_host_identity import listening
from m4_parallel_exec import ROOT, child, sdk


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_for(check, proc=None):
    end = time.monotonic() + 8
    while not check():
        if proc and proc.poll() is not None:
            raise RuntimeError(f"Peer exited with {proc.returncode}")
        if time.monotonic() >= end:
            raise TimeoutError("Forwarding endpoint did not become ready")
        time.sleep(.025)


def bind(sock, addr):
    sock.bind(addr)
    sock.listen(1)
    sock.settimeout(8)


def exchange(listener, address, family):
    received = []
    data = bytes(range(251)) * 1021
    def serve():
        peer, _ = listener.accept()
        with peer, peer.makefile("rb") as stream:
            peer.settimeout(10)
            received.append(stream.read())
            peer.sendall(received[0][::-1])
    task = threading.Thread(target=serve, daemon=True)
    task.start()
    with socket.socket(family) as peer, peer.makefile("rb") as stream:
        peer.settimeout(10)
        peer.connect(address)
        peer.sendall(data)
        peer.shutdown(socket.SHUT_WR)
        assert stream.read() == data[::-1]
    task.join(8)
    assert received == [data] and not task.is_alive()


def denied(address, family):
    with socket.socket(family) as peer:
        peer.settimeout(2)
        assert peer.connect_ex(address) != 0, address


def client_case(work, unix, remote, daemon_port, library, example, user=None, service=None):
    family = socket.AF_UNIX if unix else socket.AF_INET
    with contextlib.ExitStack() as stack:
        target = service if service is not None else stack.enter_context(socket.socket(family))
        listener = (work / "client-listener").as_posix() if unix else ("127.0.0.1", 0)
        dest = (work / "client-target").as_posix() if unix else ("127.0.0.1", 0)
        if service is None:
            bind(target, dest)
        dest = target.getsockname()
        target_name, target_port = (dest, 0) if unix else dest
        listen_name, listen_port = (listener, 0) if unix else listener
        mode = ("remote" if remote else "direct") + ("-unix" if unix else "-tcp")
        command = [sys.executable, "-B", example, "--library", library, "--host-key", work/"host.pub",
                   "--identity", work/"user", "--user", user or getpass.getuser(), "--port", str(daemon_port), "--once", mode,
                   listen_name if remote else target_name, target_name if remote else listen_name,
                   "--remote-port", str(listen_port if remote else target_port),
                   "--local-port", str(target_port if remote else listen_port)]
        try:
            with child(command, stdout=sp.PIPE, text=True) as proc:
                lines = queue.Queue()
                reader = threading.Thread(target=lambda: lines.put(proc.stdout.readline()), daemon=True)
                reader.start()
                line = lines.get(timeout=10).strip().split()
                assert line and line[0] == "BOUND", line
                active = line[1] if unix else (line[1], int(line[2]))
                exchange(target, active, family)
                assert proc.wait(timeout=9) == 0
                denied(active, family)
        finally:
            if unix:
                Path(dest).unlink(missing_ok=True)
        print("HotStone client", mode, "duplex + half-close + cancellation OK", flush=True)


def server_case(work, unix, remote, library, example):
    family = socket.AF_UNIX if unix else socket.AF_INET
    ssh_port = port()
    mode = ("listen" if remote else "direct") + ("-unix" if unix else "-tcp")
    destination = str(work/"server-dest") if unix else ("127.0.0.1", 0)
    with socket.socket(family) as service:
        bind(service, destination)
        dest = service.getsockname()
        listen = str(work/("server-remote-listen" if remote else "server-local-listen")) if unix else ("127.0.0.1", port())
        selection = listen if remote else dest
        args = [selection] if unix else [selection[0], str(0 if remote else selection[1])]
        daemon = [sys.executable, "-B", example, "--library", library, "--host-key", work/"host", "--public-key",
                  work/"user.pub", "--port", str(ssh_port), "--"+mode, *args]
        ssh = ["ssh", "-F", "none", "-M", "-S", str(work/"master"), "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
               "-o", "IdentityAgent=none", "-o", "StrictHostKeyChecking=yes", "-o", "HostKeyAlias=m5-peer",
               "-o", f"UserKnownHostsFile={work/'known'}", "-o", "GlobalKnownHostsFile=none",
               "-p", str(ssh_port), "-i", work/"user"]
        peer = "hotstone@127.0.0.1"
        def ctl(*args, check=True):
            return sp.run([*ssh[:3], "-S", str(work/"master"), *args, peer], check=check, capture_output=True, timeout=7)
        def spec(address):
            return address if unix else f"{address[0]}:{address[1]}"
        try:
            with listening(daemon, work), child([*ssh, "-NT", peer]) as master:
                wait_for(lambda: (work/"master").is_socket(), master)
                if remote:
                    wrong = str(work/"other-socket") if unix else f"0.0.0.0:0:{spec(dest)}"
                    if unix:
                        wrong += ":" + dest
                    assert ctl("-O", "forward", "-R", wrong, check=False).returncode != 0
                else:
                    if unix:
                        wrong_local = str(work/"denied-listener")
                        wrong = wrong_local + ":" + str(work/"other-socket")
                        ctl("-O", "forward", "-L", wrong)
                        with socket.socket(family) as request:
                            request.settimeout(4)
                            request.connect(wrong_local)
                            assert not request.recv(1)
                        ctl("-O", "cancel", "-L", wrong)
                    else:
                        failed = sp.run([*ssh[:3], "-S", str(work/"master"), "-W", f"127.0.0.1:{port()}", peer],
                                        stdin=sp.DEVNULL, capture_output=True, timeout=5, check=False)
                        assert failed.returncode != 0, failed
                side = sp.run([*ssh[:3], "-S", str(work/"master"), peer, "hotstone-test"],
                              capture_output=True, check=True, timeout=8)
                assert b"HotStone" in side.stdout, side
                flag = "-R" if remote else "-L"
                configured = (str(listen) if unix else ("127.0.0.1:0" if remote else spec(listen))) + ":" + spec(dest)
                if unix and remote:
                    sentinel = Path(listen)
                    sentinel.write_bytes(b"existing endpoint")
                    assert ctl("-O", "forward", flag, configured, check=False).returncode != 0
                    assert sentinel.read_bytes() == b"existing endpoint"
                    sentinel.unlink()
                out = ctl("-O", "forward", flag, configured)
                if remote and not unix:
                    listen = ("127.0.0.1", int(out.stdout.strip()))
                exchange(service, listen, family)
                ctl("-O", "cancel", flag, configured)
                denied(listen, family)
                if unix and remote:
                    assert not Path(listen).exists()
                ctl("-O", "exit")
                master.wait(timeout=5)
        finally:
            if unix:
                Path(dest).unlink(missing_ok=True)
        print("HotStone server", mode, "denial + parallel session + duplex + cancel OK", flush=True)


def run():
    with tempfile.TemporaryDirectory(prefix=".hs-m5-", dir=Path.home()) as tmp:
        work = Path(tmp)
        for key in ("host", "user"):
            sp.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", work/key], check=True)
        (work/"known").write_text("m5-peer " + (work/"host.pub").read_text())
        ssh_port = port()
        config = work/"sshd_config"
        config.write_text(f"HostKey {work}/host\nAuthorizedKeysFile {work}/user.pub\nAllowUsers {getpass.getuser()}\n"
                          f"Port {ssh_port}\nListenAddress 127.0.0.1\nPidFile {work}/pid\n"
                          "AuthenticationMethods publickey\nPermitRootLogin no\nAllowTcpForwarding yes\n"
                          "AllowStreamLocalForwarding yes\nAllowAgentForwarding no\nPermitUserRC no\n")
        with child(["/usr/sbin/sshd", "-D", "-e", "-f", config]) as daemon:
            wait_for(lambda: (work/"pid").is_file(), daemon)
            for unix in (False, True):
                for remote in (False, True):
                    client_case(work, unix, remote, ssh_port, sdk("client", False)/"lib/libsshhs_client.so",
                                ROOT/"Client Bibiliothek/beispiel/hotstone-forward.py")
                    server_case(work, unix, remote, sdk("server", False)/"lib/libsshhs_server.so",
                                ROOT/"Server Bibliothek/beispiel/hotstone-testserver.py")


if __name__ == "__main__":
    run()
