"""Independently verify parser claims before any Linux account authority.

The parser cannot choose a replayable session id: the signing transcript must
include the broker's fresh KEXINIT cookie. Only the broker owns the signing key.
No native transport code runs inside this verifier.
"""
import hashlib
import hmac
import os
import struct
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def ssh_string(value):
    return struct.pack('>I', len(value)) + value


class Fields:
    def __init__(self, value, limit=65536):
        if not isinstance(value, bytes) or len(value) > limit:
            raise ValueError('Invalid broker field buffer')
        self.value = value
        self.offset = 0

    def byte(self):
        if self.offset >= len(self.value):
            raise ValueError('Missing broker byte')
        value = self.value[self.offset]
        self.offset += 1
        return value

    def string(self, limit=32768):
        if len(self.value) - self.offset < 4:
            raise ValueError('Missing broker string length')
        length = struct.unpack_from('>I', self.value, self.offset)[0]
        self.offset += 4
        if length > limit or length > len(self.value) - self.offset:
            raise ValueError('Invalid broker string length')
        result = self.value[self.offset:self.offset + length]
        self.offset += length
        return result

    def end(self):
        if self.offset != len(self.value):
            raise ValueError('Trailing broker data')


def raw_public(key):
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def key_blob(key):
    return ssh_string(b'ssh-ed25519') + ssh_string(key)


class AuthGuard:
    def __init__(self, user, login_public, host_key, account_check, *, timeout=20, clock=time.monotonic):
        if not isinstance(host_key, Ed25519PrivateKey) or len(login_public) != 32:
            raise ValueError('Separate Ed25519 host and login keys required')
        if hmac.compare_digest(raw_public(host_key.public_key()), login_public):
            raise ValueError('Host identity must differ from the login key')
        self.user = user.encode('utf-8')
        self.login_public = login_public
        self.host_key = host_key
        self.host_blob = key_blob(raw_public(host_key.public_key()))
        self.account_check = account_check
        self.clock = clock
        self.deadline = clock() + timeout
        self.session_id = None
        self.cookie = None
        self.authenticated = False
        self.auth_requests = 0
        self.signatures = 0
        self.sign_window = clock()
        self.window_signatures = 0

    def check_deadline(self):
        if not self.authenticated and self.clock() >= self.deadline:
            raise TimeoutError('Authentication deadline exceeded')

    def challenge(self):
        self.check_deadline()
        if self.cookie is not None:
            raise PermissionError('An exchange challenge is already outstanding')
        now = self.clock()
        if now - self.sign_window >= 60:
            self.sign_window, self.window_signatures = now, 0
        if (not self.authenticated and self.signatures >= 2) or self.window_signatures >= 32:
            raise PermissionError('Host-signature rate limit exceeded')
        self.cookie = os.urandom(16)
        return self.cookie

    def sign_exchange(self, encoded):
        self.check_deadline()
        if self.cookie is None:
            raise PermissionError('No fresh broker exchange challenge')
        fields = Fields(encoded)
        algorithm = fields.byte()
        if algorithm not in (1, 2):
            raise ValueError('Unknown exchange-hash algorithm')
        values = [fields.string() for _ in range(8)]
        fields.end()
        client_version, server_version, client_init, server_init, host, qc, qs, secret = values
        if (not client_version.startswith(b'SSH-2.0-') or len(client_version) > 253
                or b'\r' in client_version or b'\n' in client_version
                or server_version != b'SSH-2.0-HotStone'
                or len(client_init) < 17 or client_init[0] != 20
                or len(server_init) < 17 or server_init[0] != 20
                or not hmac.compare_digest(server_init[1:17], self.cookie)
                or not hmac.compare_digest(host, self.host_blob)
                or not qc or not qs or not 1 <= len(secret) <= 65):
            raise PermissionError('Exchange transcript does not match the broker challenge and identity')
        digest = (hashlib.sha256 if algorithm == 1 else hashlib.sha512)(encoded[1:]).digest()
        self.cookie = None
        self.signatures += 1
        self.window_signatures += 1
        if self.session_id is None:
            self.session_id = digest
        return self.host_key.sign(digest)

    def authenticate(self, encoded):
        self.check_deadline()
        if self.authenticated or self.session_id is None:
            raise PermissionError('Authentication is out of order')
        self.auth_requests += 1
        if self.auth_requests > 12:
            raise PermissionError('Broker authentication budget exhausted')
        fields = Fields(encoded, 4096)
        session_id, request, encoded_signature = (fields.string(64), fields.string(2048), fields.string(128))
        fields.end()
        if not hmac.compare_digest(session_id, self.session_id):
            raise PermissionError('Authentication is for a different connection')
        fields = Fields(request, 2048)
        if (fields.byte() != 50 or fields.string(256) != self.user
                or fields.string(32) != b'ssh-connection'
                or fields.string(32) != b'publickey' or fields.byte() != 1
                or fields.string(32) != b'ssh-ed25519'
                or not hmac.compare_digest(fields.string(128), key_blob(self.login_public))):
            raise PermissionError('Authentication request does not match the configured account and key')
        fields.end()
        fields = Fields(encoded_signature, 128)
        if fields.string(32) != b'ssh-ed25519':
            raise PermissionError('Unexpected user signature algorithm')
        signature = fields.string(64)
        fields.end()
        if len(signature) != 64:
            raise PermissionError('Invalid user signature length')
        Ed25519PublicKey.from_public_bytes(self.login_public).verify(signature, ssh_string(session_id) + request)
        self.account_check()
        self.check_deadline()
        self.authenticated = True
        return b'\x01'

    def require_session(self):
        if not self.authenticated:
            raise PermissionError('No independently authenticated Linux session')
