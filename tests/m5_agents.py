"""P59/P61. Two disposable agents, simultaneous transports and multiple pinned exec sessions."""
import contextlib
import ctypes as C
import os
import runpy
import socket
import struct
import subprocess as sp
import sys
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from m3_host_identity import listening
from m4_parallel_exec import child, sdk
from m5_forward import port, wait_for


def paired_client(work, sock, ssh_port):
    root = sdk("client", False)
    sample = runpy.run_path(str(root / "beispiel/hotstone-sk-client.py"))
    lib = sample["load_api"](root / "lib/libsshhs_client.so.1")
    lib.libsshHS_client_set_exec_channels.argtypes = [C.c_void_p, C.POINTER(C.c_char_p), C.c_size_t, C.c_uint32]
    lib.libsshHS_client_set_agent_forward.argtypes = [C.c_void_p]
    def public(name):
        blob = sample["read_public"](work / (name + ".pub"), b"ssh-ed25519")[1]
        return sample["KEY"].from_buffer_copy(blob)
    key = serialization.load_ssh_private_key((work / "user").read_bytes(), password=None)
    config = sample["Config"]
    cfg = config(C.sizeof(config), b"hotstone", b"hotstone-test", public("host"), public("user"), 1)
    commands = (C.c_char_p * 2)(b"hotstone-test", b"hotstone-agent-count")
    outputs = [bytearray(), bytearray()]
    statuses, grants = {}, []
    event = sample["Event"]()
    ctx = lib.libsshHS_client_new()
    assert ctx
    try:
        assert lib.libsshHS_client_set_exec_channels(ctx, commands, 2, 8192) == 0
        assert lib.libsshHS_client_set_agent_forward(ctx) == 0 and lib.libsshHS_client_start(ctx, C.byref(cfg)) == 0
        with socket.create_connection(("127.0.0.1", ssh_port), timeout=12) as peer, contextlib.closing(sample["ForwardedAgent"](sock)) as agent:
            while True:
                kind = lib.libsshHS_client_next(ctx, C.byref(event))
                if kind <= 0:
                    assert kind == 0, (kind, outputs, statuses)
                    break
                reply = b""
                if kind == 1:
                    reply = peer.recv(min(event.length, 65536))
                    assert reply
                elif kind == 2:
                    peer.sendall(C.string_at(event.data, event.length))
                elif kind == 3:
                    reply = key.sign(C.string_at(event.data, event.length))
                elif kind in (23, 24, 25, 26, 28, 30):
                    reply = agent.event(kind, event, peer)
                    if kind in (28, 30):
                        grants.append((kind, reply))
                elif kind in (15, 16):
                    assert kind == 15
                    outputs[event.value].extend(C.string_at(event.data, event.length))
                    reply = struct.pack(">I", event.length)
                elif kind == 17:
                    statuses[event.value] = int.from_bytes(C.string_at(event.data, event.length), "big")
                elif kind == 18:
                    reply = b"\x01"
                else:
                    assert kind == 4, kind
                assert lib.libsshHS_client_reply(ctx, reply, len(reply)) == 0
    finally:
        lib.libsshHS_client_free(ctx)
    assert outputs == [b"HotStone SSH test OK\r\n", b"Agent identities: 1\n"] and statuses == {0:0, 1:0}, (outputs, statuses)
    assert grants == [(30, b"\x01"), (28, b"\x01")], grants


def main():
    with tempfile.TemporaryDirectory(prefix=".hs-agents-", dir=Path.home()) as tmp, contextlib.ExitStack() as stack:
        work, actors = Path(tmp), []
        for key in ("host", "user", "one", "two"):
            sp.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", work/key], check=True)
        (work/"known").write_text("hs-agent " + (work/"host.pub").read_text())
        ssh_port = port()
        root = sdk("server",False)
        cmd = [sys.executable, "-B", root/"beispiel/hotstone-testserver.py", "--library", root/"lib/libsshhs_server.so.1",
               "--public-key", "user.pub", "--host-key", "host", "--port", str(ssh_port),
               "--completed-connections", "4", "--agent-forward", "--parallel-exec"]
        log = []
        stack.enter_context(listening(cmd, work, transcript=log))
        for i in range(2):
            sock, control = work/f"agent{i}", work/f"master{i}"
            proc = stack.enter_context(child(["ssh-agent", "-D", "-a", sock], stdout=sp.DEVNULL, stderr=sp.DEVNULL))
            wait_for(sock.is_socket, proc)
            env = dict(os.environ, SSH_AUTH_SOCK=str(sock))
            for name in ("one", "two")[:i+1]:
                sp.run(["ssh-add", work/name], env=env, check=True, capture_output=True)
            ssh = ["ssh", "-F", "none", "-S", str(control), "-p", str(ssh_port), "-i", str(work/"user"),
                   "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", f"IdentityAgent={sock}", "-o", "HostKeyAlias=hs-agent",
                   "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={work/'known'}", "-o", "GlobalKnownHostsFile=none"]
            user = "hotstone@127.0.0.1"
            master = stack.enter_context(child([*ssh, "-A", "-MNT", user], env=env, stderr=sp.DEVNULL))
            wait_for(control.is_socket, master)
            actors.append((ssh, env, sock, master))
        def call(i, *opts, command=None):
            ssh, env, _, _ = actors[i]
            return sp.run([*ssh, *opts, user, *([command] if command else [])], env=env, capture_output=True, timeout=12, check=True)
        for i in range(2):
            assert call(i, "-A", command="hotstone-agent-count").stdout == f"Agent identities: {i+1}\n".encode()
            assert call(i, "-A", command="hotstone-test").stdout == b"HotStone SSH test OK\r\n"
        call(0, "-O", "exit")
        actors[0][3].wait(5)
        assert call(1, "-A", command="hotstone-agent-count").stdout == b"Agent identities: 2\n"
        assert "Agent request auth-agent-req@openssh.com" in log, log
        paired_client(work, actors[0][2], ssh_port)
        assert "Agent request agent-req" in log, log
        call(1, "-O", "exit")
        print("P59 OpenSSH fallback and RFC 9987 requests observed. Both channel types carried a verified agent query.")
        print("P61 two concurrent transports, 1 vs 2 identities, fixed exec on each, second agent available after closing the first.")


if __name__ == "__main__":
    main()
