"""Independent root-guard trust-boundary and bounded private-RPC regressions."""
import array
import hashlib
import os
from pathlib import Path
import socket
import struct
import sys
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

SOURCE = Path(__file__).resolve().parents[1] / "src" / "hotstone-login"
sys.path.insert(0, str(SOURCE))
import auth_guard
import broker_protocol as rpc


class Clock:
    now = 100.0

    def __call__(self):
        return self.now


def kexinit(cookie, role):
    names = [b"curve25519-sha256,kex-strict-" + role + b"-v00@openssh.com", b"ssh-ed25519",
             b"chacha20-poly1305@openssh.com", b"chacha20-poly1305@openssh.com",
             b"", b"", b"none", b"none", b"", b""]
    return b"\x14" + cookie + b"".join(auth_guard.ssh_string(item) for item in names) + bytes(5)


class AuthGuardTests(unittest.TestCase):
    def setUp(self):
        self.login = Ed25519PrivateKey.generate()
        self.host = Ed25519PrivateKey.generate()
        self.clock = Clock()
        self.account_checks = 0
        self.guard = self.new_guard()

    def account_check(self):
        self.account_checks += 1

    def new_guard(self, account_check=None):
        return auth_guard.AuthGuard("alice", auth_guard.raw_public(self.login.public_key()), self.host,
                                    account_check or self.account_check, clock=self.clock)

    def transcript(self, guard=None, algorithm=1, **changes):
        guard = guard or self.guard
        fields = dict(client_version=b"SSH-2.0-OpenSSH_guard_fixture", server_version=b"SSH-2.0-HotStone",
                      client_init=kexinit(b"client-nonce-123", b"c"),
                      server_init=kexinit(guard.challenge(), b"s"), host=guard.host_blob,
                      qc=b"c" * 32, qs=b"s" * 32, secret=b"\x01" + b"k" * 32)
        fields.update(changes)
        return bytes([algorithm]) + b"".join(auth_guard.ssh_string(value) for value in fields.values())

    def establish(self, guard=None, algorithm=1):
        guard = guard or self.guard
        transcript = self.transcript(guard, algorithm)
        signature = guard.sign_exchange(transcript)
        digest = (hashlib.sha256 if algorithm == 1 else hashlib.sha512)(transcript[1:]).digest()
        self.host.public_key().verify(signature, digest)
        self.assertEqual(guard.session_id, digest)
        return transcript

    def proof(self, guard=None, *, signer=None, user=b"alice", service=b"ssh-connection",
              key=None, has_signature=1, method=b"publickey", signature_algorithm=b"ssh-ed25519"):
        guard = guard or self.guard
        request = (b"\x32" + auth_guard.ssh_string(user) + auth_guard.ssh_string(service)
                   + auth_guard.ssh_string(method) + bytes([has_signature])
                   + auth_guard.ssh_string(b"ssh-ed25519")
                   + auth_guard.ssh_string(auth_guard.key_blob(key or guard.login_public)))
        signature = (signer or self.login).sign(auth_guard.ssh_string(guard.session_id) + request)
        blob = auth_guard.ssh_string(signature_algorithm) + auth_guard.ssh_string(signature)
        return b"".join(auth_guard.ssh_string(part) for part in (guard.session_id, request, blob))

    def test_hash_recalculation_and_proof_allow_exact_account(self):
        self.establish()
        with self.assertRaises(PermissionError):
            self.guard.require_session()
        self.assertEqual(self.guard.authenticate(self.proof()), b"\x01")
        self.assertEqual(self.account_checks, 1)
        self.assertTrue(self.guard.authenticated)
        self.guard.require_session()

    def test_sha512_exchange_preserves_sixty_four_byte_session_id(self):
        self.establish(algorithm=2)
        self.assertEqual(len(self.guard.session_id), 64)
        self.guard.authenticate(self.proof())

    def test_no_linux_session_before_valid_proof(self):
        with self.assertRaises(PermissionError):
            self.guard.require_session()
        self.establish()
        with self.assertRaises(PermissionError):
            self.guard.require_session()
        self.assertEqual(self.account_checks, 0)

    def test_key_possession_signature_is_verified_independently(self):
        self.establish()
        with self.assertRaises(InvalidSignature):
            self.guard.authenticate(self.proof(signer=Ed25519PrivateKey.generate()))
        self.assertFalse(self.guard.authenticated)
        self.assertEqual(self.account_checks, 0)

    def test_signed_proof_cannot_be_replayed_on_second_connection(self):
        self.establish()
        proof = self.proof()
        second = self.new_guard()
        self.establish(second)
        self.assertNotEqual(second.session_id, self.guard.session_id)
        with self.assertRaises(PermissionError):
            second.authenticate(proof)
        self.assertFalse(second.authenticated)
        self.assertEqual(self.account_checks, 0)

    def test_duplicate_authentication_is_refused(self):
        self.establish()
        proof = self.proof()
        self.guard.authenticate(proof)
        with self.assertRaises(PermissionError):
            self.guard.authenticate(proof)
        self.assertEqual(self.account_checks, 1)

    def test_host_key_is_not_a_login_key(self):
        with self.assertRaises(ValueError):
            auth_guard.AuthGuard("alice", auth_guard.raw_public(self.host.public_key()), self.host, self.account_check)

    def test_other_host_identity_cannot_obtain_exchange_signature(self):
        wrong_host = auth_guard.key_blob(auth_guard.raw_public(Ed25519PrivateKey.generate().public_key()))
        transcript = self.transcript(host=wrong_host)
        with self.assertRaises(PermissionError):
            self.guard.sign_exchange(transcript)
        self.assertEqual(self.guard.signatures, 0)
        self.assertIsNone(self.guard.session_id)

    def test_signing_requires_issued_and_matching_fresh_nonce(self):
        transcript = self.transcript()
        unrelated = self.new_guard()
        with self.assertRaises(PermissionError):
            unrelated.sign_exchange(transcript)
        unrelated.challenge()
        with self.assertRaises(PermissionError):
            unrelated.sign_exchange(transcript)
        self.assertIsNone(unrelated.session_id)

    def test_nonce_and_transcript_cannot_be_reused(self):
        transcript = self.establish()
        with self.assertRaises(PermissionError):
            self.guard.sign_exchange(transcript)
        self.guard.challenge()
        with self.assertRaises(PermissionError):
            self.guard.sign_exchange(transcript)

    def test_outstanding_nonce_cannot_be_replaced(self):
        nonce = self.guard.challenge()
        with self.assertRaises(PermissionError):
            self.guard.challenge()
        self.assertEqual(self.guard.cookie, nonce)

    def test_transcript_rejects_mismatched_metadata(self):
        cases = ({"server_version": b"SSH-2.0-forged"}, {"client_version": b"SSH-2.0-x\n"},
                 {"client_init": b""}, {"server_init": b"\x14" + bytes(16)}, {"qc": b""},
                 {"qs": b""}, {"secret": b""}, {"secret": bytes(66)})
        for changes in cases:
            with self.subTest(changes=list(changes)):
                guard = self.new_guard()
                with self.assertRaises(PermissionError):
                    guard.sign_exchange(self.transcript(guard, **changes))

    def test_transcript_rejects_invalid_hash_selector_and_extra_bytes(self):
        for selector in (0, 3):
            guard = self.new_guard()
            with self.assertRaises(ValueError):
                guard.sign_exchange(self.transcript(guard, selector))
        transcript = self.transcript()
        with self.assertRaises(ValueError):
            self.guard.sign_exchange(transcript + b"extra")

    def test_valid_signature_cannot_change_user_service_method_or_key(self):
        self.establish()
        cases = ({"user": b"mallory"}, {"service": b"other"}, {"method": b"none"},
                 {"has_signature": 0}, {"key": bytes(32)}, {"signature_algorithm": b"ssh-rsa"})
        for changes in cases:
            with self.subTest(changes=list(changes)), self.assertRaises(PermissionError):
                self.guard.authenticate(self.proof(**changes))
        self.assertEqual(self.account_checks, 0)
        self.assertFalse(self.guard.authenticated)

    def test_account_policy_denial_does_not_authorize_session(self):
        def denied():
            raise PermissionError("account expired")
        guard = self.new_guard(denied)
        self.establish(guard)
        with self.assertRaises(PermissionError):
            guard.authenticate(self.proof(guard))
        with self.assertRaises(PermissionError):
            guard.require_session()

    def test_timeout_during_account_check_does_not_authorize_session(self):
        def slow_policy():
            self.clock.now += 21
        guard = self.new_guard(slow_policy)
        self.establish(guard)
        with self.assertRaises(TimeoutError):
            guard.authenticate(self.proof(guard))
        self.assertFalse(guard.authenticated)

    def test_pre_authentication_deadline_applies_to_challenge_and_signing(self):
        transcript = self.transcript()
        self.clock.now += 20
        with self.assertRaises(TimeoutError):
            self.guard.sign_exchange(transcript)
        with self.assertRaises(TimeoutError):
            self.guard.challenge()

    def test_invalid_signature_budget_is_finite(self):
        self.establish()
        wrong = self.proof(signer=Ed25519PrivateKey.generate())
        for _ in range(12):
            with self.assertRaises(InvalidSignature):
                self.guard.authenticate(wrong)
        with self.assertRaisesRegex(PermissionError, "budget"):
            self.guard.authenticate(wrong)
        self.assertEqual(self.account_checks, 0)

    def test_host_signatures_have_pre_authentication_and_rate_limits(self):
        self.establish()
        first_id = self.guard.session_id
        self.guard.sign_exchange(self.transcript())
        with self.assertRaises(PermissionError):
            self.guard.challenge()
        self.guard.authenticate(self.proof())
        for _ in range(30):
            self.guard.sign_exchange(self.transcript())
        with self.assertRaises(PermissionError):
            self.guard.challenge()
        self.clock.now += 61
        self.guard.sign_exchange(self.transcript())
        self.assertEqual(self.guard.session_id, first_id)

    def test_fields_reject_truncation_overflow_and_trailing_data(self):
        for value in (b"", b"\0", b"\0\0\0", struct.pack(">I", 10) + b"x", bytes([255]) * 4):
            with self.subTest(value=value), self.assertRaises(ValueError):
                auth_guard.Fields(value).string()
        with self.assertRaises(ValueError):
            auth_guard.Fields(bytes(65537))
        with self.assertRaises(ValueError):
            auth_guard.Fields(b"x").end()

    def test_malformed_proof_never_calls_account_policy(self):
        self.establish()
        for proof in (b"", bytes(4097), self.proof() + b"trailing", auth_guard.ssh_string(bytes(65))):
            with self.subTest(size=len(proof)), self.assertRaises(ValueError):
                self.guard.authenticate(proof)
        self.assertEqual(self.account_checks, 0)
        self.assertFalse(self.guard.authenticated)


class BrokerProtocolTests(unittest.TestCase):
    def pair(self):
        left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.addCleanup(left.close)
        self.addCleanup(right.close)
        left.settimeout(1)
        right.settimeout(1)
        return left, right

    def test_binary_roundtrip_and_maximum_frame_size(self):
        left, right = self.pair()
        for block in (b"a\0\xff", bytes(rpc.MAX_MESSAGE - rpc.HEADER.size)):
            rpc.send(left, 54, 17, block)
            self.assertEqual(rpc.receive(right), (54, 17, block))

    def test_send_refuses_oversized_and_non_binary_data(self):
        left, _ = self.pair()
        for block in (bytes(rpc.MAX_MESSAGE), "text", bytearray(b"text")):
            with self.subTest(type=type(block)), self.assertRaises(ValueError):
                rpc.send(left, 1, data=block)

    def test_short_and_truncated_messages_are_refused(self):
        left, right = self.pair()
        left.send(b"short")
        with self.assertRaises(ValueError):
            rpc.receive(right)
        left.send(bytes(rpc.MAX_MESSAGE + 1))
        with self.assertRaises(ValueError):
            rpc.receive(right)

    def test_descriptor_passing_is_refused_without_fd_leak(self):
        left, right = self.pair()
        read_fd, write_fd = os.pipe()
        self.addCleanup(os.close, read_fd)
        self.addCleanup(os.close, write_fd)
        before = len(list(Path("/proc/self/fd").iterdir()))
        left.sendmsg([rpc.HEADER.pack(1, 0)], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [read_fd]))])
        with self.assertRaises(ValueError):
            rpc.receive(right)
        self.assertEqual(len(list(Path("/proc/self/fd").iterdir())), before)

    def test_peer_close_is_not_a_valid_message(self):
        left, right = self.pair()
        left.close()
        with self.assertRaises(EOFError):
            rpc.receive(right)

    def test_response_must_match_request_kind_and_identifier(self):
        for kind, value in ((53, 1), (54, 2)):
            left, right = self.pair()
            rpc.send(right, kind, value, b"reply")
            with self.subTest(reply=(kind, value)), self.assertRaises(ValueError):
                rpc.request(left, 54, 1, b"proof")

    def test_failure_response_is_permission_denial(self):
        left, right = self.pair()
        rpc.send(right, rpc.FAILURE, 0, b"not trusted output")
        with self.assertRaises(PermissionError):
            rpc.request(left, 54, 1, b"proof")

    def test_matching_response_returns_only_payload(self):
        left, right = self.pair()
        rpc.send(right, 54, 1, b"\x01")
        self.assertEqual(rpc.request(left, 54, 1, b"proof"), b"\x01")
        self.assertEqual(rpc.receive(right), (54, 1, b"proof"))


if __name__ == "__main__":
    unittest.main()
