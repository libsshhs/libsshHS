"""Local-only SSH fixture for test_windows.ps1. No OS logins or command execution."""
import base64
import io
import logging
import socket
import sys
import threading
import time

import paramiko
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def ephemeral_host():
    raw = Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
        serialization.NoEncryption())
    return paramiko.Ed25519Key.from_private_key(io.StringIO(raw.decode("ascii")))


class Fixture(paramiko.ServerInterface):
    def __init__(self, client_key):
        self.client_key = client_key
        self.shell = threading.Event()
        self.offered_key = False
        self.request = None

    def get_allowed_auths(self, username):
        return "publickey"

    def check_auth_publickey(self, username, key):
        self.offered_key = True
        if username == "phaseone" and key == self.client_key:
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        if kind == "session" and chanid == 0:
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_pty_request(self, *args):
        return True

    def check_channel_shell_request(self, channel):
        self.request = b"shell"
        self.shell.set()
        return True

    def check_channel_exec_request(self, channel, command):
        # Record the literal bytes. Never execute a server command.
        self.request = command
        self.shell.set()
        return True


def main():
    logging.getLogger("paramiko").setLevel(logging.CRITICAL)
    client = paramiko.Ed25519Key(data=base64.b64decode(sys.stdin.readline().strip(), validate=True))
    host = ephemeral_host()
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(45)
        print(listener.getsockname()[1], host.get_base64(), flush=True)
        # Failed first login, successful retry, failed retry, success. Both
        # handover operations also exercise their independent failure paths.
        start = b"sudo hotstone-login-setup --switch-openssh"
        confirm = b"sudo hotstone-login-setup --confirm"
        expected = [(b"shell", 127), (b"shell", 0), (b"shell", 1), (b"shell", 0),
                    (start, 1), (start, 0), (confirm, 127), (confirm, 0)]
        for number in range(len(expected) + 1):
            conn, peer = listener.accept()
            with conn, paramiko.Transport(conn) as transport:
                fixture = Fixture(client)
                transport.add_server_key(host)
                try:
                    transport.start_server(server=fixture)
                    channel = transport.accept(timeout=20)
                except EOFError:
                    # Strict checking can disconnect before NEWKEYS completes.
                    if number != len(expected):
                        raise
                    channel = None
                if number == len(expected):
                    if channel is not None or fixture.offered_key or transport.is_authenticated():
                        raise RuntimeError("The wrong host key was accepted.")
                    print("refused", flush=True)
                    return
                if channel is None or not fixture.shell.wait(20):
                    raise RuntimeError("No verified public-key session.")
                request, status = expected[number]
                if fixture.request != request:
                    raise RuntimeError("Unexpected SSH command.")
                channel.sendall(b"HotStone local fixture - authenticated as phaseone\r\n")
                if status == 127 and request == b"shell":
                    channel.sendall(b"-bash: Connect-HotStone: command not found\r\nlogout\r\n")
                channel.send_exit_status(status)
                channel.close()
                print(f"authenticated {status}", flush=True)
                # Let the Windows client close first to avoid a TCP reset.
                deadline = time.monotonic() + 2
                while transport.is_active() and time.monotonic() < deadline:
                    time.sleep(.02)


if __name__ == "__main__":
    main()
