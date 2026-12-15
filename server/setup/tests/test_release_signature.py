"""Real Ed25519 delivery verification, including replacement-key attacks."""
import hashlib
from pathlib import Path
import sys
import tempfile
import unittest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from release_signature import sign, verify


class ReleaseSignatureTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.artifact = self.base / 'bundle'
        self.artifact.write_bytes(b'Independent reviewed delivery')
        self.sig = self.base / 'signature'
        self.private, self.public = self.base / 'private.pem', self.base / 'public.pem'
        self.key = Ed25519PrivateKey.generate()
        self.private.write_bytes(self.key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
        self.private.chmod(0o600)
        self.public.write_bytes(self.key.public_key().public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo))
        self.pin = hashlib.sha256(self.public.read_bytes()).hexdigest()
        sign(self.artifact, self.private, self.sig)

    def test_valid_signature_and_independent_pin(self):
        self.assertEqual(verify(self.artifact, self.sig, self.public, self.pin), hashlib.sha256(self.artifact.read_bytes()).hexdigest())

    def test_changed_payload_fails_even_with_recomputed_plain_checksum(self):
        self.artifact.write_bytes(b'Altered delivery')
        (self.base / 'SHA256SUMS').write_text(hashlib.sha256(self.artifact.read_bytes()).hexdigest())
        with self.assertRaises(InvalidSignature):
            verify(self.artifact, self.sig, self.public, self.pin)

    def test_new_attacker_key_and_signature_fail_against_independent_pin(self):
        key = Ed25519PrivateKey.generate()
        self.public.write_bytes(key.public_key().public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo))
        self.sig.write_bytes(key.sign(self.artifact.read_bytes()))
        with self.assertRaisesRegex(ValueError, 'trusted pin'):
            verify(self.artifact, self.sig, self.public, self.pin)

    def test_absent_or_malformed_trust_anchor_fails(self):
        for bad in ('', '0' * 63, 'Z' * 64):
            with self.subTest(pin=bad), self.assertRaises(ValueError):
                verify(self.artifact, self.sig, self.public, bad)

    def test_truncated_signature_and_overwriting_are_rejected(self):
        with self.assertRaises(FileExistsError):
            sign(self.artifact, self.private, self.sig)
        self.sig.write_bytes(self.sig.read_bytes()[:-1])
        with self.assertRaisesRegex(ValueError, 'signature size'):
            verify(self.artifact, self.sig, self.public, self.pin)
