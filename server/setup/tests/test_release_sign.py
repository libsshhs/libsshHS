"""Publisher key continuity, authorized rotation and secret-handling checks."""
import hashlib
from io import StringIO
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

TOOLS = Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(TOOLS))
import release_sign


class StableReleaseSigningTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.keys = self.base / "external-keys"
        self.keys.mkdir(mode=0o700)
        self.output = self.base / "delivery"
        self.output.mkdir()
        self.artifact = self.output / "project.zip"
        self.artifact.write_bytes(b"Reviewed release payload")
        self.signature = self.output / "project.zip.sig"
        self.release = "0.1.0~preview.5-1"
        self.private, self.public, self.pin = self.make_key("stable")

    def make_key(self, name, password=None):
        key = Ed25519PrivateKey.generate()
        private, public = self.keys / (name + ".pem"), self.keys / (name + ".pub.pem")
        private.write_bytes(key.private_bytes(
            ser.Encoding.PEM, ser.PrivateFormat.PKCS8,
            ser.NoEncryption() if password is None else ser.BestAvailableEncryption(password)))
        private.chmod(0o600)
        public.write_bytes(key.public_key().public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo))
        return private, public, hashlib.sha256(public.read_bytes()).hexdigest()

    def sign(self, **overrides):
        options = dict(private_key=self.private, public_key=self.public,
                       trusted_key_sha256=self.pin, release=self.release)
        options.update(overrides)
        return release_sign.sign_release(self.artifact, self.signature, **options)

    def verify(self, **overrides):
        options = dict(public_key=self.public, trusted_key_sha256=self.pin, release=self.release)
        options.update(overrides)
        return release_sign.verify_release(self.artifact, self.signature, **options)

    def transition(self, *, new_public=None):
        if new_public is None:
            private, public, pin = self.make_key("successor")
        else:
            private, public, pin = None, new_public, hashlib.sha256(new_public.read_bytes()).hexdigest()
        document, signature = self.output / "transition.json", self.output / "transition.sig"
        release_sign.create_transition(
            document, signature, previous_private_key=self.private,
            previous_public_key=self.public, new_public_key=public,
            trusted_key_sha256=self.pin, release=self.release)
        return private, public, pin, dict(previous_public_key=self.public,
                                         transition=document, transition_signature=signature)

    def test_two_releases_use_same_external_key_without_generation(self):
        first = self.sign()
        self.assertEqual(self.verify(), first)
        next_artifact = self.output / "next.zip"
        next_artifact.write_bytes(b"A different subsequent release")
        second = release_sign.sign_release(
            next_artifact, self.output / "next.sig", private_key=self.private,
            public_key=self.public, trusted_key_sha256=self.pin, release="0.1.0~preview.6-1")
        self.assertEqual(first["public_key_sha256"], second["public_key_sha256"])
        self.assertNotEqual(first["artifact_sha256"], second["artifact_sha256"])

    def test_same_key_signature_does_not_claim_to_verify_artifact_version(self):
        signed = self.sign()
        checked = self.verify(release="a-different-caller-supplied-version")
        self.assertEqual(checked["artifact_sha256"], signed["artifact_sha256"])
        self.assertEqual(checked["public_key_sha256"], self.pin)
        self.assertEqual(checked["requested_release"], "a-different-caller-supplied-version")
        self.assertNotIn("release", checked)
        self.assertNotIn("verified_release", checked)

    def test_missing_trust_anchor_or_key_never_creates_signature(self):
        for value in ("", "0" * 63, "Z" * 64):
            with self.subTest(pin=value), self.assertRaises(ValueError):
                self.sign(trusted_key_sha256=value)
            self.assertFalse(self.signature.exists())
        with self.assertRaises(FileNotFoundError):
            self.sign(private_key=self.keys / "missing.pem")
        self.assertFalse(self.signature.exists())

    def test_replacement_key_is_rejected_without_signed_transition(self):
        private, public, _ = self.make_key("replacement")
        with self.assertRaisesRegex(ValueError, "Changed signing key"):
            self.sign(private_key=private, public_key=public)
        self.assertFalse(self.signature.exists())

    def test_authorized_transition_signs_and_verifies_for_exact_release(self):
        private, public, pin, transition = self.transition()
        result = self.sign(private_key=private, public_key=public, **transition)
        self.assertEqual(result["public_key_sha256"], pin)
        self.assertEqual(self.verify(public_key=public, **transition), result)
        with self.assertRaisesRegex(ValueError, "exact key and release"):
            self.verify(public_key=public, release="0.1.0~preview.6-1", **transition)

    def test_new_key_cannot_sign_its_own_transition(self):
        private, public, _, transition = self.transition()
        key = ser.load_pem_private_key(private.read_bytes(), password=None)
        transition["transition_signature"].write_bytes(key.sign(transition["transition"].read_bytes()))
        with self.assertRaises(InvalidSignature):
            self.sign(private_key=private, public_key=public, **transition)
        self.assertFalse(self.signature.exists())

    def test_modified_transition_is_rejected_before_signature_creation(self):
        private, public, _, transition = self.transition()
        payload = json.loads(transition["transition"].read_text())
        payload["release"] = "unreviewed-release"
        transition["transition"].write_text(json.dumps(payload))
        with self.assertRaisesRegex(ValueError, "exact key and release"):
            self.sign(private_key=private, public_key=public, **transition)
        self.assertFalse(self.signature.exists())

    def test_replacement_previous_key_cannot_become_trusted(self):
        private, public, _, transition = self.transition()
        _, impostor, _ = self.make_key("impostor")
        transition["previous_public_key"] = impostor
        with self.assertRaisesRegex(ValueError, "independent trusted pin"):
            self.sign(private_key=private, public_key=public, **transition)

    def test_redundant_transition_and_same_key_rotation_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "must not also"):
            self.sign(previous_public_key=self.public)
        with self.assertRaisesRegex(ValueError, "different new key"):
            self.transition(new_public=self.public)

    def test_private_key_must_match_authorized_public_key(self):
        private, _, _ = self.make_key("wrong-private")
        with self.assertRaisesRegex(ValueError, "does not match"):
            self.sign(private_key=private)
        self.assertFalse(self.signature.exists())

    def test_key_and_key_directory_permissions_are_enforced(self):
        self.private.chmod(0o644)
        with self.assertRaisesRegex(ValueError, "0600"):
            self.sign()
        self.private.chmod(0o600)
        self.keys.chmod(0o755)
        with self.assertRaisesRegex(ValueError, "0700"):
            self.sign()
        self.assertFalse(self.signature.exists())

    def test_private_key_inside_release_output_is_rejected(self):
        unsafe = self.output / "private.pem"
        unsafe.write_bytes(self.private.read_bytes())
        unsafe.chmod(0o600)
        with self.assertRaisesRegex(ValueError, "outside the project"):
            self.sign(private_key=unsafe)
        self.assertFalse(self.signature.exists())

    def test_private_key_inside_project_is_rejected(self):
        with patch.object(release_sign, "PROJECT_ROOT", self.base):
            with self.assertRaisesRegex(ValueError, "outside the project"):
                self.sign()
        self.assertFalse(self.signature.exists())

    def test_symlink_private_key_and_parent_are_rejected(self):
        link = self.keys / "linked.pem"
        link.symlink_to(self.private)
        with self.assertRaisesRegex(ValueError, "Symlink"):
            self.sign(private_key=link)
        alias = self.base / "key-directory-alias"
        alias.symlink_to(self.keys, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "Symlink"):
            self.sign(private_key=alias / self.private.name)
        self.assertFalse(self.signature.exists())

    def test_signature_is_exclusive_and_changed_payload_fails_verification(self):
        self.sign()
        original = self.signature.read_bytes()
        with self.assertRaises(FileExistsError):
            self.sign()
        self.assertEqual(self.signature.read_bytes(), original)
        self.artifact.write_bytes(b"Changed after signing")
        with self.assertRaises(InvalidSignature):
            self.verify()

    def test_transition_does_not_replace_existing_signature(self):
        _, new, _ = self.make_key("new")
        sig = self.output / "existing.sig"
        sig.write_bytes(b"Keep this exact historical signature")
        output = self.output / "new-transition.json"
        with self.assertRaises(FileExistsError):
            release_sign.create_transition(output, sig, previous_private_key=self.private,
                previous_public_key=self.public, new_public_key=new,
                trusted_key_sha256=self.pin, release=self.release)
        self.assertFalse(output.exists())
        self.assertEqual(sig.read_bytes(), b"Keep this exact historical signature")

    def test_encrypted_key_requires_correct_password(self):
        private, public, pin = self.make_key("encrypted", b"fixture-password-12")
        for password in (None, b"wrong"):
            with self.subTest(password_present=password is not None), self.assertRaisesRegex(ValueError, "Cannot unlock"):
                self.sign(private_key=private, public_key=public, trusted_key_sha256=pin, password=password)
            self.assertFalse(self.signature.exists())
        self.sign(private_key=private, public_key=public, trusted_key_sha256=pin, password=b"fixture-password-12")
        self.verify(public_key=public, trusted_key_sha256=pin)

    def test_cli_encrypted_key_uses_pipe_and_does_not_log_password(self):
        secret = b"fixture-sensitive-password"
        private, public, pin = self.make_key("cli-encrypted", secret)
        command = [sys.executable, str(TOOLS / "release_sign.py"), "sign",
                   str(self.artifact), str(self.signature), "--private-key", str(private),
                   "--public-key", str(public), "--trusted-key-sha256", pin,
                   "--release", self.release, "--password-fd", "0"]
        result = subprocess.run(command, input=secret + b"\n", capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(secret, result.stdout + result.stderr)
        self.assertEqual(json.loads(result.stdout)["public_key_sha256"], pin)
        self.assertNotIn(secret.decode(), " ".join(command))
        self.verify(public_key=public, trusted_key_sha256=pin)

    def test_cli_wrong_password_does_not_print_it_or_create_output(self):
        private, public, pin = self.make_key("cli-wrong-password", b"correct-fixture-password")
        secret = b"incorrect-sensitive-fixture"
        result = subprocess.run(
            [sys.executable, str(TOOLS / "release_sign.py"), "sign", str(self.artifact),
             str(self.signature), "--private-key", str(private), "--public-key", str(public),
             "--trusted-key-sha256", pin, "--release", self.release, "--password-fd", "0"],
            input=secret, capture_output=True, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(secret, result.stdout + result.stderr)
        self.assertNotIn(b"Traceback", result.stderr)
        self.assertFalse(self.signature.exists())

    def test_interactive_password_is_not_emitted_in_signing_result(self):
        private, public, pin = self.make_key("interactive", b"hidden-fixture-passphrase")
        output = StringIO()
        with patch.object(release_sign.getpass, "getpass", return_value="hidden-fixture-passphrase") as prompt:
            with patch("sys.stdout", output):
                release_sign.main([
                    "sign", str(self.artifact), str(self.signature),
                    "--private-key", str(private), "--public-key", str(public),
                    "--trusted-key-sha256", pin, "--release", self.release, "--ask-password"])
        prompt.assert_called_once()
        self.assertNotIn("hidden-fixture-passphrase", output.getvalue())
        self.verify(public_key=public, trusted_key_sha256=pin)

    def test_private_fifo_is_rejected_without_waiting_for_a_writer(self):
        fifo = self.keys / "not-a-key"
        os.mkfifo(fifo, 0o600)
        with self.assertRaisesRegex(ValueError, "regular files"):
            self.sign(private_key=fifo)
        self.assertFalse(self.signature.exists())

    def test_interactive_password_refuses_unsafe_echo_fallback(self):
        with patch.object(release_sign.getpass, "getpass", side_effect=release_sign.getpass.GetPassWarning):
            with self.assertRaisesRegex(ValueError, "Hidden terminal input is unavailable"):
                release_sign._prompt_password()

    def test_private_key_owned_by_someone_else_is_rejected(self):
        actual = os.geteuid()
        with patch.object(release_sign.os, "geteuid", return_value=actual + 1):
            with self.assertRaisesRegex(ValueError, "belong to the signer"):
                self.sign()
        self.assertFalse(self.signature.exists())

    def test_symlink_signature_target_is_not_overwritten(self):
        previous = self.output / "previous.sig"
        previous.write_bytes(b"Preserve existing delivery")
        self.signature.symlink_to(previous)
        with self.assertRaises(FileExistsError):
            self.sign()
        self.assertEqual(previous.read_bytes(), b"Preserve existing delivery")

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL is required for independent signature interoperability")
    def test_artifact_and_transition_signatures_verify_with_installed_openssl(self):
        private, public, _, transition = self.transition()
        self.sign(private_key=private, public_key=public, **transition)
        for key, artifact, signature in (
                (public, self.artifact, self.signature),
                (self.public, transition["transition"], transition["transition_signature"])):
            with self.subTest(artifact=artifact.name):
                result = subprocess.run(
                    [shutil.which("openssl"), "pkeyutl", "-verify", "-pubin", "-rawin",
                     "-inkey", str(key), "-in", str(artifact), "-sigfile", str(signature)],
                    capture_output=True, timeout=10)
                self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
