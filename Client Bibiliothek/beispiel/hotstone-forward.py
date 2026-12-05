#!/usr/bin/env python3
"""Forward one explicitly selected TCP or Unix endpoint with a pinned Ed25519 host."""
import argparse
import ctypes as C
import ipaddress
import os
import runpy
import socket
import struct
from contextlib import closing
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HERE = Path(__file__).resolve().parent
api = runpy.run_path(str(HERE / "hotstone-sk-client.py"))
module = HERE / "forward_endpoints.py"
if not module.is_file():
    module = HERE.parents[1] / "Server Bibliothek/beispiel/forward_endpoints.py"
SelectedEndpoint = runpy.run_path(str(module))["SelectedEndpoint"]


def forward(lib, transport, user, host, user_key, endpoint, once):
    kind, name, port = endpoint.kind, endpoint.name, endpoint.port
    pub = user_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    keybuf, config, event = api["KEY"], api["Config"], api["Event"]()
    cfg = config(C.sizeof(config), user.encode(), b"forward", keybuf.from_buffer_copy(host), keybuf.from_buffer_copy(pub), 1)
    lib.libsshHS_client_set_forward_endpoint.argtypes = [C.c_void_p, C.c_uint32, C.c_char_p, C.c_size_t, C.c_uint32]
    lib.libsshHS_client_cancel_forward.argtypes = [C.c_void_p]
    ctx = lib.libsshHS_client_new()
    if not ctx:
        raise MemoryError("Could not allocate SSH client")
    try:
        if lib.libsshHS_client_set_forward_endpoint(ctx, kind, name, len(name), port) or lib.libsshHS_client_start(ctx, C.byref(cfg)):
            raise ValueError("Invalid forwarding configuration")
        while True:
            tag = lib.libsshHS_client_next(ctx, C.byref(event))
            if tag <= 0:
                if tag:
                    raise RuntimeError(f"SSH forwarding ended with status {tag}")
                return
            answer = b""
            if tag == 1:
                answer = transport.recv(min(65536, event.length))
                if not answer:
                    lib.libsshHS_client_stop(ctx, -9)
                    continue
            elif tag == 2:
                transport.sendall(C.string_at(event.data, event.length))
            elif tag == 3:
                answer = user_key.sign(C.string_at(event.data, event.length))
            elif tag == 4:
                pass  # The library verified the pinned key and the handshake signature.
            elif tag in (23, 24, 25, 26, 27, 49, 50):
                data = C.string_at(event.data, event.length)
                answer = endpoint.event(tag, event.value, data, transport, False, 30)
                if tag == 50:
                    if kind == 1:
                        local, local_port = endpoint.local
                        actual = endpoint.listen(struct.pack(">I", len(local)) + local + struct.pack(">I", local_port))
                        if not actual:
                            raise OSError("Local listener unavailable")
                        bound = (local, int.from_bytes(actual, "big"))
                    elif kind == 3:
                        endpoint.listen_unix(endpoint.local[0])
                        bound = endpoint.local
                    else:
                        bound = endpoint.bound
                    print("BOUND", os.fsdecode(bound[0]), bound[1], flush=True)
                if tag == 26 and once and lib.libsshHS_client_cancel_forward(ctx):
                    raise RuntimeError("Could not cancel forwarding")
            else:
                raise RuntimeError(f"Unexpected forwarding event {tag}")
            if lib.libsshHS_client_reply(ctx, answer, len(answer)):
                raise RuntimeError("Invalid event reply")
    finally:
        lib.libsshHS_client_free(ctx)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--library", type=Path, required=True)
    parser.add_argument("--host-key", type=Path, required=True, help="pinned OpenSSH public host key")
    parser.add_argument("--identity", type=Path, required=True, help="private Ed25519 test identity")
    parser.add_argument("--user", required=True)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--once", action="store_true", help="cancel after closing the first endpoint channel")
    parser.add_argument("mode", choices=("direct-tcp", "remote-tcp", "direct-unix", "remote-unix"))
    parser.add_argument("remote", help="authorized destination or bind address at the SSH server")
    parser.add_argument("local", help="local bind address (direct) or destination (remote)")
    parser.add_argument("--remote-port", type=int, default=0)
    parser.add_argument("--local-port", type=int, default=0)
    args = parser.parse_args()
    kind = ("direct-tcp", "remote-tcp", "direct-unix", "remote-unix").index(args.mode) + 1
    if kind <= 2:
        if not all(ipaddress.ip_address(a).is_loopback for a in (args.local, args.remote)):
            parser.error("This example accepts numeric loopback endpoints")
        if not (int(kind == 1) <= args.remote_port <= 65535 and int(kind == 2) <= args.local_port <= 65535):
            parser.error("Expected valid endpoint ports")
    else:
        if args.local_port or args.remote_port or not args.remote.startswith("/"):
            parser.error("Unix endpoints require absolute paths and port zero")
        SelectedEndpoint.private_path(os.fsencode(args.local))
    key = serialization.load_ssh_private_key(args.identity.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        parser.error("Expected an Ed25519 identity")
    host = api["read_public"](args.host_key, b"ssh-ed25519")[1]
    with (
        closing(SelectedEndpoint(kind, os.fsencode(args.remote), args.remote_port,
                                 (os.fsencode(args.local), args.local_port))) as endpoint,
        socket.create_connection((args.host, args.port), timeout=30) as transport,
    ):
        forward(api["load_api"](args.library.resolve()), transport, args.user, host, key, endpoint, args.once)


if __name__ == "__main__":
    main()
