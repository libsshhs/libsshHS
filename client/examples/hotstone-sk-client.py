#!/usr/bin/env python3
"""Run one SSH command with a pinned host and a security key or RSA identity in the local OpenSSH agent."""

import argparse
import base64
import ctypes as C
import os
import queue
import select
import socket
import stat
import struct
import sys
import threading
import time
from pathlib import Path

SK = b"sk-ssh-ed25519@openssh.com"
EC_SK = b"sk-ecdsa-sha2-nistp256@openssh.com"
RSA = b"ssh-rsa"
KEY = C.c_ubyte * 32
WINDOWS_AGENT_PIPE = r"\\.\pipe\openssh-ssh-agent"


class Config(C.Structure):
    _fields_ = [("size", C.c_size_t), ("user", C.c_char_p), ("command", C.c_char_p),
                ("host_key", KEY), ("user_key", KEY), ("host_known", C.c_uint32)]


class Policy(C.Structure):
    _fields_ = [("size", C.c_size_t), ("kex", C.c_uint32), ("ciphers", C.c_uint32),
                ("flags", C.c_uint32), ("attempts", C.c_uint32), ("rekey", C.c_uint64)]


class Event(C.Structure):
    _fields_ = [("data", C.c_void_p), ("length", C.c_size_t), ("value", C.c_uint32)]


class Transport(C.Structure):
    _fields_ = [("size", C.c_size_t), ("exchanges", C.c_uint32), ("kex", C.c_uint32),
                ("c2s", C.c_uint32), ("s2c", C.c_uint32), ("strict", C.c_uint32)]


def field(data):
    return struct.pack(">I", len(data)) + data


def unpack_field(data):
    if len(data) < 4:
        raise ValueError("Incomplete SSH string")
    size = int.from_bytes(data[:4], "big")
    if size > len(data) - 4:
        raise ValueError("Incomplete SSH string")
    return data[4:4 + size], data[4 + size:]


def read_public(path, algorithm):
    with path.open("rb") as stream:
        line = stream.read(8193)
    if len(line) > 8192 or len(line.splitlines()) != 1:
        raise ValueError(f"{path}: expected one OpenSSH public key")
    parts = line.split()
    accepted = (algorithm,) if isinstance(algorithm, bytes) else algorithm
    if len(parts) < 2 or parts[0] not in accepted:
        raise ValueError(f"{path}: unexpected public key algorithm")
    algorithm = parts[0]
    blob = base64.b64decode(parts[1], validate=True)
    name, rest = unpack_field(blob)
    if name != algorithm:
        raise ValueError(f"{path}: inconsistent public key algorithm")
    if algorithm in (EC_SK, RSA):
        # The Windows DLL validates the full key and application before start.
        return blob, None, None
    public, rest = unpack_field(rest)
    application = None
    if algorithm == SK:
        application, rest = unpack_field(rest)
    if name != algorithm or len(public) != 32 or rest:
        raise ValueError(f"{path}: invalid public key")
    return blob, public, application


class AgentRefusal(Exception):
    pass


def read_exact(stream, size):
    buf = bytearray()
    while len(buf) < size:
        part = stream.read(size - len(buf))
        if not part:
            raise OSError("Agent closed the connection")
        buf.extend(part)
    return bytes(buf)


def agent_exchange(stream, blob, message, flags=0):
    packet = field(b"\x0d" + field(blob) + field(message) + struct.pack(">I", flags))
    view = memoryview(packet)
    while view:
        sent = stream.write(view)
        if not sent:
            raise OSError("Agent write failed")
        view = view[sent:]
    size = int.from_bytes(read_exact(stream, 4), "big")
    if not 1 <= size <= 1105:
        raise ValueError("Invalid agent response size")
    reply = read_exact(stream, size)
    if reply == b"\x05":
        raise AgentRefusal("Agent declined to sign")
    if reply[0] != 14:
        raise ValueError("Unexpected agent response")
    signature, rest = unpack_field(reply[1:])
    if rest:
        raise ValueError("Trailing agent response data")
    return signature


def sign_with_agent(blob, message, flags=0):
    # Waiting on a Windows named pipe is synchronous. Keep Ctrl+C and the
    # local deadline effective while the agent is waiting for the user's touch.
    result = queue.Queue(maxsize=1)

    def exchange():
        try:
            if os.name == "nt":
                with open(WINDOWS_AGENT_PIPE, "r+b", buffering=0) as stream:
                    signature = agent_exchange(stream, blob, message, flags)
            else:
                address = os.environ.get("SSH_AUTH_SOCK")
                if not address:
                    raise OSError("SSH_AUTH_SOCK is unset")
                with socket.socket(socket.AF_UNIX) as agent:
                    agent.settimeout(60)
                    agent.connect(address)
                    with agent.makefile("rwb", buffering=0) as stream:
                        signature = agent_exchange(stream, blob, message, flags)
            result.put(signature)
        except (OSError, ValueError, AgentRefusal) as exc:
            result.put(exc)

    threading.Thread(target=exchange, daemon=True).start()
    deadline = time.monotonic() + 60
    while True:
        try:
            reply = result.get(timeout=0.2)
            break
        except queue.Empty:
            if time.monotonic() >= deadline:
                raise TimeoutError("Security key operation timed out") from None
    if isinstance(reply, Exception):
        raise reply
    return reply


def load_api(path):
    lib = C.CDLL(str(path.resolve(strict=True)))
    handle = C.c_void_p
    for name, result, args in (
        ("new", handle, []), ("free", None, [handle]),
        ("configure", C.c_int32, [handle, C.POINTER(Policy)]),
        ("set_security_key", C.c_int32, [handle, C.c_char_p, C.c_size_t, C.c_uint32]),
        ("start", C.c_int32, [handle, C.POINTER(Config)]),
        ("next", C.c_int32, [handle, C.POINTER(Event)]),
        ("reply", C.c_int32, [handle, C.c_char_p, C.c_size_t]),
        ("stop", C.c_int32, [handle, C.c_int32]),
    ):
        fn = getattr(lib, "libsshHS_client_" + name)
        fn.argtypes, fn.restype = args, result
    for name in ("set_public_key_blob", "set_rsa_host_key"):
        fn = getattr(lib, "libsshHS_client_" + name, None)
        if fn is not None:
            fn.argtypes = [handle, C.c_char_p, C.c_size_t] + ([C.c_uint32] if name == "set_public_key_blob" else [])
            fn.restype = C.c_int32
    return lib


class ForwardedAgent:
    def __init__(self, path):
        self.path = path
        self.peer = None

    def close(self):
        if self.peer is not None:
            self.peer.close()
            self.peer = None

    def event(self, kind, event, transport):
        if kind == 30:
            print("Warning: this server can request signatures from the selected SSH agent during this connection.",
                  file=sys.stderr, flush=True)
            return b"\x01"
        data = C.string_at(event.data, event.length) if event.length else b""
        if kind == 28:
            self.close()
            try:
                info = self.path.lstat()
                if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                    return b"\x00"
                self.peer = socket.socket(socket.AF_UNIX)
                self.peer.settimeout(8)
                self.peer.connect(str(self.path))
                if hasattr(socket, "SO_PEERCRED"):
                    _, uid, _ = struct.unpack("3i", self.peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                    if uid != os.geteuid():
                        raise PermissionError("Unexpected local signer account")
                self.peer.sendall(field(data))
                with self.peer.makefile("rb", buffering=0) as response:
                    if read_exact(response, 4) != bytes([0, 0, 0, 1]) or read_exact(response, 1) != b"\x06":
                        raise ValueError("Local agent refused session binding")
                return b"\x01"
            except (OSError, ValueError):
                self.close()
                return b"\x00"
        if kind == 26:
            self.close()
        elif kind == 23 and event.value == 2:
            ready, _, _ = select.select([transport, self.peer], [], [], transport.gettimeout())
            if transport in ready:
                return b"\x01"
            if self.peer not in ready:
                raise TimeoutError("Agent forwarding idle deadline reached")
            cap = int.from_bytes(data, "big")
            if not 1 <= cap <= 32768:
                raise ValueError("Invalid forwarded channel capacity")
            local = self.peer.recv(cap)
            return b"\x03" + local if local else b"\x04"
        elif kind == 24:
            self.peer.sendall(data)
        elif kind == 25:
            self.peer.shutdown(socket.SHUT_WR)
        else:
            raise RuntimeError("Unexpected agent forwarding event")
        return b""


def run_client(lib, transport, user, command, host_public, identity, require_uv, signer=sign_with_agent,
               stdout=None, stderr=None, forward_path=None):
    blob, public, application = identity
    rsa_host = len(host_public) != 32
    cfg = Config(C.sizeof(Config), user.encode(), command.encode(),
                 KEY() if rsa_host else KEY.from_buffer_copy(host_public),
                 KEY() if public is None else KEY.from_buffer_copy(public), int(not rsa_host))
    ctx = lib.libsshHS_client_new()
    if not ctx:
        raise MemoryError("Could not allocate SSH client")
    forward = ForwardedAgent(forward_path) if forward_path is not None else None
    try:
        if forward:
            if os.name != "posix":
                raise ValueError("This agent endpoint requires a Unix-domain socket")
            lib.libsshHS_client_set_agent_forward.argtypes = [C.c_void_p]
            if lib.libsshHS_client_set_agent_forward(ctx):
                raise ValueError("Could not enable agent forwarding")
        policy = Policy(size=C.sizeof(Policy))
        if rsa_host:
            set_host = getattr(lib, "libsshHS_client_set_rsa_host_key", None)
            if set_host is None or set_host(ctx, host_public, len(host_public)):
                raise ValueError("Invalid or unsupported RSA host pin")
        if public is None:
            set_key = getattr(lib, "libsshHS_client_set_public_key_blob", None)
            if set_key is None or set_key(ctx, blob, len(blob), int(require_uv)):
                raise ValueError("Invalid or unsupported public key or UV setting")
        elif lib.libsshHS_client_set_security_key(ctx, application, len(application), int(require_uv)):
            raise ValueError("Invalid security key application")
        if (lib.libsshHS_client_configure(ctx, C.byref(policy))
                or lib.libsshHS_client_start(ctx, C.byref(cfg))):
            raise ValueError("Invalid SSH client configuration")
        event = Event()
        while True:
            kind = lib.libsshHS_client_next(ctx, C.byref(event))
            if kind <= 0:
                return kind if kind else event.value
            answer = b""
            if kind == 1:
                answer = transport.recv(min(event.length, 65536))
                if not answer:
                    lib.libsshHS_client_stop(ctx, -9)
                    continue
            elif kind == 2:
                transport.sendall(C.string_at(event.data, event.length))
            elif kind == 4:
                pass  # The library has matched the pinned host and verified its signature.
            elif kind in (23, 24, 25, 26, 28, 30) and forward is not None:
                answer = forward.event(kind, event, transport)
            elif kind in (6, 7):
                stream = (stdout or sys.stdout.buffer) if kind == 6 else (stderr or sys.stderr.buffer)
                stream.write(C.string_at(event.data, event.length))
            elif kind in (11, 57):
                try:
                    message = C.string_at(event.data, event.length)
                    if kind == 57 and event.value in (256, 512):
                        # SSH_AGENT_RSA_SHA2_256 and SSH_AGENT_RSA_SHA2_512.
                        answer = signer(blob, message, 2 if event.value == 256 else 4)
                    elif kind == 11 or event.value == 1:
                        answer = signer(blob, message)
                    else:
                        raise ValueError("Unexpected signing algorithm")
                except KeyboardInterrupt:
                    lib.libsshHS_client_stop(ctx, -11)
                    continue
                except TimeoutError:
                    lib.libsshHS_client_stop(ctx, -10)
                    continue
                except AgentRefusal:
                    lib.libsshHS_client_stop(ctx, -16)
                    continue
            else:
                raise RuntimeError(f"Unexpected SSH event {kind}")
            if lib.libsshHS_client_reply(ctx, answer, len(answer)):
                raise ValueError("Invalid event reply from transport or signer")
    finally:
        if forward:
            forward.close()
        lib.libsshHS_client_free(ctx)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--library", type=Path, required=True)
    parser.add_argument("--public-key", type=Path, required=True, help="agent public key (Ed25519-SK, or ECDSA-SK / RSA with Windows auth.2)")
    parser.add_argument("--host-key", type=Path, required=True, help="trusted Ed25519 or RSA public key for this host and port")
    parser.add_argument("--user", required=True)
    parser.add_argument("--port", type=int, default=22)
    parser.add_argument("--idle-timeout", type=float, metavar="SECONDS",
                        help="end the session when the server sends nothing for this long (default: no limit)")
    parser.add_argument("--require-uv", action="store_true", help="also require signed user verification")
    parser.add_argument("--forward-agent-socket", type=Path, help="Unix: explicitly allow this host to request "
                        "signatures from the selected session-binding-capable SSH agent")
    parser.add_argument("host")
    parser.add_argument("command")
    args = parser.parse_args()
    if args.idle_timeout is not None and args.idle_timeout <= 0:
        parser.error("--idle-timeout must be positive")
    lib = load_api(args.library)
    host_blob, host_public, _ = read_public(args.host_key, (b"ssh-ed25519", RSA))
    if host_public is None:
        if len(host_blob) <= 32:
            raise ValueError("Invalid RSA host blob")
        host_public = host_blob
    identity = read_public(args.public_key, (SK, EC_SK, RSA))
    with socket.create_connection((args.host, args.port), timeout=30) as conn:
        # The connect timeout would otherwise also end a command that is silent for that long.
        conn.settimeout(args.idle_timeout)
        status = run_client(lib, conn, args.user, args.command, host_public, identity, args.require_uv,
                            forward_path=args.forward_agent_socket)
    if status < 0:
        explanations = {-7: "authentication denied", -10: "timeout", -11: "cancelled", -16: "agent refused"}
        print(f"HotStone {status}: {explanations.get(status, 'SSH error')}", file=sys.stderr)
        return 130 if status == -11 else 255
    return min(status, 255)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, RuntimeError) as error:
        sys.exit(str(error))
