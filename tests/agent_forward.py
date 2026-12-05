"""TXT-AGENT: explicit forwarding to a disposable OpenSSH agent and Unix endpoint permissions."""

import argparse
import contextlib
import ctypes as C
import getpass
import os
import runpy
import socket
import stat
import subprocess as sp
import sys
import tempfile
import threading
import time
from pathlib import Path

from m3_host_identity import listening


def client_case(work, sock, library, source):
    from cryptography.hazmat.primitives import serialization
    driver = runpy.run_path(str(source.parents[1] / "Client Bibiliothek/beispiel/hotstone-sk-client.py"))
    lib = driver["load_api"](library)
    lib.libsshHS_client_set_agent_forward.argtypes = [C.c_void_p]
    key = serialization.load_ssh_private_key((work / "user").read_bytes(), password=None)
    account = getpass.getuser()
    conf = work / "sshd_config"
    conf.write_text(f"HostKey {work}/host\nAuthorizedKeysFile {work}/user.pub\nAllowUsers {account}\n"
                    "AuthenticationMethods publickey\nPermitRootLogin no\nAllowAgentForwarding yes\nAllowTcpForwarding no\n"
                    "PermitUserRC no\nPermitTTY no\nForceCommand /usr/bin/ssh-add -l\n")
    fingerprint = sp.check_output(["ssh-keygen", "-lf", work / "agent-identity.pub"]).split()[1]
    def public(name):
        return driver["KEY"].from_buffer_copy(driver["read_public"](work / (name + ".pub"), b"ssh-ed25519")[1])
    cfg_type = driver["Config"]
    cfg = cfg_type(C.sizeof(cfg_type), account.encode(), b"fixture", public("host"), public("user"), 1)
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(10)
        def serve():
            conn, _ = listener.accept()
            with conn:
                sp.run(["/usr/sbin/sshd", "-i", "-e", "-f", conf], stdin=conn, stdout=conn, stderr=sp.DEVNULL,
                       timeout=18, check=False)
        server = threading.Thread(target=serve, daemon=True)
        server.start()
        ctx = lib.libsshHS_client_new()
        assert ctx
        out = bytearray()
        events = []
        try:
            assert lib.libsshHS_client_set_agent_forward(ctx) == 0 and lib.libsshHS_client_start(ctx, C.byref(cfg)) == 0
            with (socket.create_connection(listener.getsockname(), timeout=12) as conn,
                  contextlib.closing(driver["ForwardedAgent"](sock)) as forward):
                event = driver["Event"]()
                while True:
                    kind = lib.libsshHS_client_next(ctx, C.byref(event))
                    if kind <= 0:
                        assert (kind, event.value) == (0, 0), (kind, event.value, events)
                        break
                    reply = b""
                    if kind == 1:
                        reply = conn.recv(event.length)
                        assert reply
                    elif kind == 2:
                        conn.sendall(C.string_at(event.data, event.length))
                    elif kind == 3:
                        reply = key.sign(C.string_at(event.data, event.length))
                    elif kind == 6:
                        out.extend(C.string_at(event.data, event.length))
                    elif kind in (23, 24, 25, 26, 28, 30):
                        events.append(kind)
                        reply = forward.event(kind, event, conn)
                    else:
                        assert kind in (4, 7), kind
                    assert lib.libsshHS_client_reply(ctx, reply, len(reply)) == 0
        finally:
            lib.libsshHS_client_free(ctx)
        server.join(5)
        assert not server.is_alive() and fingerprint in out and events.count(30) == events.count(28) == 1
        print("TXT-AGENT-C native client: explicit consent, verified session binding and disposable identity at OpenSSH")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = Path(__file__).resolve().parents[1] / "Server Bibliothek/beispiel"
    parser.add_argument("--library", type=Path, required=True)
    parser.add_argument("--client-library", type=Path)
    args = parser.parse_args()
    endpoint = runpy.run_path(str(source / "forward_endpoints.py"))["AgentSocket"]
    with contextlib.closing(endpoint()) as first, contextlib.closing(endpoint()) as second:
        assert first.path is None and second.path is None
        assert first.permit() == second.permit() == bytes([1])
        a, b = Path(first.path), Path(second.path)
        assert a.parent != b.parent
        for path in (a, b):
            assert stat.S_ISSOCK(path.stat().st_mode) and stat.S_IMODE(path.stat().st_mode) == 0o600
            assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
        first.close()
        assert not a.parent.exists() and b.is_socket()
    assert not b.parent.exists()
    with tempfile.TemporaryDirectory(prefix=".hs-agent-", dir=Path.home()) as tmp:
        work = Path(tmp)
        for key in ("host", "user", "agent-identity"):
            sp.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key], cwd=work, check=True, timeout=10)
        (work / "known_hosts").write_bytes(b"agent.test " + (work / "host.pub").read_bytes())
        sock = work / "fixture.sock"
        with sp.Popen(["ssh-agent", "-D", "-a", sock], cwd=work, stdout=sp.DEVNULL, stderr=sp.DEVNULL) as agent:
            try:
                for _ in range(100):
                    if sock.is_socket():
                        break
                    time.sleep(0.02)
                env = dict(os.environ, SSH_AUTH_SOCK=str(sock))
                sp.run(["ssh-add", "agent-identity"], cwd=work, env=env, capture_output=True, timeout=5, check=True)
                if args.client_library:
                    client_case(work, sock, args.client_library, source)
                for enable, ask, expected in ((False, True, b"HotStone SSH test OK"), (True, False, b"Agent unavailable"),
                                              (True, True, b"Agent identities: 1")):
                    with socket.socket() as reserve:
                        reserve.bind(("127.0.0.1", 0))
                        port = str(reserve.getsockname()[1])
                    cmd = [sys.executable, "-B", source / "hotstone-testserver.py", "--library", args.library.resolve(),
                           "--host-key", "host", "--public-key", "user.pub", "--port", port]
                    with listening([*cmd, *(["--agent-forward"] if enable else [])], work):
                        result = sp.run(["ssh", "-F", "none", "-nT", "-A" if ask else "-a", "-p", port, "-i", "user",
                                         "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=" + str(sock),
                                         "-o", "StrictHostKeyChecking=yes", "-o", "HostKeyAlias=agent.test",
                                         "-o", "UserKnownHostsFile=known_hosts", "-o", "GlobalKnownHostsFile=none",
                                         "hotstone@127.0.0.1", "hotstone-agent-count" if enable else "hotstone-test"],
                                        env=env, cwd=work, capture_output=True, timeout=14, check=False)
                        assert result.stdout.strip() == expected and result.returncode == int(enable and not ask), result
            finally:
                agent.terminate()
                agent.wait(timeout=4)
        print("TXT-AGENT Linux: default denied, client opt-out, explicit request, disposable identity, 0700/0600 and cleanup passed")


if __name__ == "__main__":
    main()
