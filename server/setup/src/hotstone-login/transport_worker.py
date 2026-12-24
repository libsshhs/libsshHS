"""Unprivileged SSH packet engine; all Linux session authority stays in broker."""
import base64
import ctypes
import json
import os
from pathlib import Path
import select
import socket
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from broker_protocol import BOOTSTRAP, receive, request
from libsshhs import Library, Policy, SSHError
from transport_sandbox import install
from preauth import Replay


def main():
    if os.getuid() == 0:
        raise PermissionError('Network parser must not be root')
    ipc = socket.socket(fileno=int(sys.argv[1]))
    kind, _, data = receive(ipc)
    if kind != BOOTSTRAP:
        raise ValueError('Missing broker configuration')
    spec = json.loads(data)
    replay = Replay(base64.b64decode(spec.get('preamble', ''), validate=True))
    native = Library('server', spec['library'])
    version = native.dll.libsshHS_server_privsep_version
    version.restype = ctypes.c_uint32
    version.argtypes = []
    if version() != 1:
        raise RuntimeError('Native privilege-separation extension 1 is required')
    host, login = (base64.b64decode(spec[key], validate=True) for key in ('host', 'login'))
    conn = socket.socket(fileno=os.dup(0))
    null = os.open(os.devnull, os.O_RDWR)
    os.dup2(null, 0)
    os.dup2(null, 1)
    os.close(null)
    conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    conn.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    deadline = time.monotonic() + spec['timeout']
    policy = Policy()
    policy.kex_mask, policy.cipher_mask, policy.flags = 15, 3, 4
    policy.auth_attempts, policy.rekey_bytes = 12, 1 << 30

    def remaining():
        if deadline is not None:
            value = deadline - time.monotonic()
            if value <= 0:
                raise TimeoutError('Authentication deadline exceeded')
            conn.settimeout(value)
            ipc.settimeout(value)

    def read(size):
        remaining()
        return replay.read(size, conn.recv)

    def write(block):
        remaining()
        replay.write(block, conn.sendall)

    def sign(_):
        raise PermissionError('Unbound host signing is disabled')

    def event(kind, ident, data):
        nonlocal deadline
        if kind == 8:
            return b'\x01' if replay.position < len(replay.prefix) or select.select([conn], [], [], 0)[0] else b''
        remaining()
        reply = request(ipc, kind, ident, data)
        if kind == 54 and reply == b'\x01':
            deadline = None
            conn.settimeout(None)
            ipc.settimeout(None)
        return reply

    # All imports and native loading complete before receiving peer protocol data.
    install()
    try:
        native.run(spec['user'], host, login, read, write, sign, event, policy=policy,
                   security_key_application=spec['sk_application'].encode('ascii') if spec.get('sk_application') else None)
    except EOFError:
        pass
    except SSHError as error:
        if error.code != -9:
            raise
    finally:
        conn.close()
        ipc.close()


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        # A fixed JSON field, never an escape sequence or secret key material.
        print(json.dumps({'event': 'transport_end', 'reason': type(error).__name__, 'detail': str(error)},
                         ensure_ascii=True), file=sys.stderr)
        sys.exit(1)
