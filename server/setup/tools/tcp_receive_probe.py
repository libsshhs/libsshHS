#!/usr/bin/env python3
"""Bounded loopback reproduction of the P5-01 receive-buffer side effect.

This compares the former SO_RCVBUF call with leaving a real accepted TCP
socket untouched. It transfers and hashes a finite raw payload; it is not an
SSH/SFTP benchmark, an artificial-RTT test or a cgroup memory measurement.
The actual listener/worker handoff is separately covered by test_preauth.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import socket
import sys
import threading

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src/hotstone-login'))
from preauth import MAX_PREFIX

CHUNK = bytes(range(256)) * 256
DEFAULT_BYTES = 32 * 1024 * 1024
MAX_BYTES = 64 * 1024 * 1024


def transfer(*, fixed, size):
    sender_errors = []
    sender_digest = hashlib.sha256()

    with socket.socket() as listener, socket.socket() as client:
        listener.bind(('127.0.0.1', 0))
        listener.listen(1)
        listener.settimeout(10)
        client.settimeout(10)
        client.connect(listener.getsockname())
        accepted, _ = listener.accept()
        with accepted:
            accepted.settimeout(10)
            initial = accepted.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
            if fixed:
                # This is the former Preview-5 call, deliberately confined to
                # the negative control. Production code no longer sets it.
                accepted.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, MAX_PREFIX)
            configured = accepted.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)

            def send():
                try:
                    left = size
                    while left:
                        block = CHUNK[:min(left, len(CHUNK))]
                        client.sendall(block)
                        sender_digest.update(block)
                        left -= len(block)
                    client.shutdown(socket.SHUT_WR)
                except Exception as error:
                    sender_errors.append(type(error).__name__ + ': ' + str(error))

            sender = threading.Thread(target=send, daemon=True)
            sender.start()
            received = 0
            digest = hashlib.sha256()
            observed = {configured}
            try:
                while True:
                    block = accepted.recv(256 * 1024)
                    if not block:
                        break
                    received += len(block)
                    digest.update(block)
                    observed.add(accepted.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF))
                    if received > size:
                        raise AssertionError('Unexpected excess bytes in loopback fixture')
                final = accepted.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
                sender.join(timeout=10)
                if sender.is_alive() or sender_errors:
                    raise AssertionError('Loopback sender failed: ' + repr(sender_errors))
                if received != size or digest.hexdigest() != sender_digest.hexdigest():
                    raise AssertionError('Loopback transfer bytes or digest differ')
            finally:
                if sender.is_alive():
                    client.close()
                    accepted.close()
                    sender.join(timeout=1)
            return {
                'configured_option': 'SO_RCVBUF=MAX_PREFIX' if fixed else 'none',
                'initial_rcvbuf_bytes': initial,
                'after_configuration_rcvbuf_bytes': configured,
                'final_rcvbuf_bytes': final,
                'observed_rcvbuf_bytes': sorted(observed),
                'growth_observed': max(observed) > configured,
                'received_bytes': received,
                'payload_sha256': digest.hexdigest(),
                'payload_matches': True,
            }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bytes', type=int, default=DEFAULT_BYTES)
    parser.add_argument('--output', type=Path,
                        default=ROOT / 'test-results/preview6-preauth/tcp-receive-probe.json')
    args = parser.parse_args()
    if not 1024 <= args.bytes <= MAX_BYTES:
        parser.error('--bytes must be between 1024 and 67108864')
    if sys.platform != 'linux' or os.getuid() == 0:
        raise PermissionError('This bounded diagnostic must run as an unprivileged Linux user')
    controls = {}
    for name in ('net/ipv4/tcp_moderate_rcvbuf', 'net/ipv4/tcp_rmem', 'net/core/rmem_max'):
        controls[name] = (Path('/proc/sys') / name).read_text().strip()
    result = {
        'status': 'passed',
        'environment': {'kernel': platform.release(), 'python': platform.python_version(),
                        'uid': os.getuid(), 'sysctls_read_only': controls},
        'max_prefix_bytes': MAX_PREFIX,
        'legacy_fixed_control': transfer(fixed=True, size=args.bytes),
        'unchanged_tcp_socket': transfer(fixed=False, size=args.bytes),
        'limits': [
            'Raw loopback TCP only, no SSH/SFTP or artificial latency',
            'SO_RCVBUF reports socket buffer capacity, not the advertised TCP window or process RSS',
            'Autotuning growth depends on kernel policy and load; no minimum growth or throughput guarantee',
            'No host sysctl, service, account or network configuration was changed',
        ],
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
