"""Empty-mode PTY requests through the public server ABI using a real SSH client."""
import argparse
import base64
import ctypes as C
import io
import runpy
import select
import socket
import struct
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
SERVER = runpy.run_path(str(ROOT / "Server Bibliothek/beispiel/hotstone-testserver.py"))
PAYLOAD = bytes(range(256)) * 32


def drive_server(lib, conn, host, user, packet_size):
    raw_key = SERVER["KEY"].from_buffer_copy
    config = SERVER["Config"](C.sizeof(SERVER["Config"]), b"hotstone", None,
                              raw_key(SERVER["raw"](host.public_key())), raw_key(SERVER["raw"](user.public_key())), 1)
    ctx = lib.libsshHS_server_new()
    assert ctx
    try:
        assert lib.libsshHS_server_set_session_handler(ctx, 1024) == 0
        assert lib.libsshHS_server_start(ctx, C.byref(config)) == 0
        event = SERVER["Event"]()
        terminal = b"\0\0\0\x05vt100" + struct.pack(">5I", 80, 24, 0, 0, 1) + b"\0"
        allocated = sent = False
        while True:
            kind = lib.libsshHS_server_next(ctx, C.byref(event))
            assert kind > 0, kind
            reply = b""
            if kind == 1:  # READ
                reply = conn.recv(event.length)
                assert reply
            elif kind == 2:  # WRITE
                conn.sendall(C.string_at(event.data, event.length))
            elif kind == 3:  # SIGN
                reply = host.sign(C.string_at(event.data, event.length))
            elif kind == 18:  # CHANNEL_WAIT
                if select.select([conn], [], [], 5 if event.value else 0)[0]:
                    reply = b"\x01"
            elif kind == 31:  # CHANNEL_PTY
                assert not allocated and C.string_at(event.data, event.length) == terminal
                allocated = True
                reply = b"\x01"
            elif kind == 33:  # CHANNEL_SERVICE
                assert allocated and C.string_at(event.data, event.length) == b"\x02pty-check"
                reply = b"\x01"
            elif kind == 14:  # CHANNEL_OUTPUT
                if sent:
                    reply = b"\0" + struct.pack(">I", 0)
                else:
                    assert struct.unpack(">I", C.string_at(event.data, event.length))[0] == packet_size
                    reply = b"\x01" + PAYLOAD
                    sent = True
            assert lib.libsshHS_server_reply(ctx, reply, len(reply)) == 0
            if kind == 17:  # CHANNEL_FINISHED
                assert allocated and sent
                return
    finally:
        lib.libsshHS_server_free(ctx)


def paramiko_client(sock, host_blob, private_key, peer):
    import paramiko
    key = paramiko.Ed25519Key.from_private_key(io.StringIO(private_key.decode("ascii")))
    with paramiko.Transport(sock) as transport:
        transport.connect(hostkey=paramiko.Ed25519Key(data=host_blob), username="hotstone", pkey=key)
        with transport.open_session(window_size=65536, max_packet_size=8192, timeout=8) as channel:
            channel.settimeout(8)
            channel.get_pty()
            channel.exec_command("pty-check")
            with channel.makefile("rb") as stdout:
                assert stdout.read() == PAYLOAD
            assert channel.recv_exit_status() == 0
        # Keep the transport alive for the server to receive the channel close.
        peer.result(timeout=10)
    return f"Paramiko {paramiko.__version__}"


def run(library, libssh2_client):
    lib = SERVER["load_api"](library)
    lib.libsshHS_server_set_session_handler.argtypes = [C.c_void_p, C.c_uint32]
    host, user = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    public = host.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
    host_blob = base64.b64decode(public.split()[1])
    private = user.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, serialization.NoEncryption())
    client, server = socket.socketpair()
    packet_size = 32768 if libssh2_client else 8192
    with ThreadPoolExecutor(max_workers=1) as pool, client, server:
        server.settimeout(10)
        peer = pool.submit(drive_server, lib, server, host, user, packet_size)
        if libssh2_client:
            with tempfile.TemporaryDirectory() as directory:
                key = Path(directory) / "user"
                key.write_bytes(private)
                key.chmod(0o600)
                pin = Path(directory) / "host.blob"
                pin.write_bytes(host_blob)
                result = subprocess.run([libssh2_client, str(client.fileno()), pin, key], pass_fds=(client.fileno(),),
                                        check=True, capture_output=True, timeout=12)
                assert result.stdout == PAYLOAD
            peer.result(timeout=10)
            name = "libssh2"
        else:
            name = paramiko_client(client, host_blob, private, peer)
    print(f"{name}: default PTY accepted, CHANNEL_PTY modes=[0], output capacity {packet_size}, "
          f"{len(PAYLOAD)} bytes received, exit 0 (server receive window 1024).")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--library", type=Path, required=True)
    parser.add_argument("--libssh2-client", type=Path, help="Unix test binary compiled from tests/reference/pty_libssh2.c")
    args = parser.parse_args()
    run(args.library, args.libssh2_client)
