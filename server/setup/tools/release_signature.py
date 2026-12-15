#!/usr/bin/env python3
"""Verify a delivery using an externally trusted Ed25519 public key.

No key creation or private-key storage is performed by this tool. Verification
requires the SHA256 of the public PEM file from an independent trusted channel;
an adjacent public key or checksum list is never trusted automatically.
For initial ZIP verification prefer the installed OpenSSL command documented
in the report, before executing any program taken from the ZIP.

Publisher signing uses release_sign.py with mandatory stable-key authorization.
The low-level sign() function below exists for cryptographic test fixtures only.
"""
import argparse
import hashlib
from pathlib import Path
import re

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def verify(artifact, signature, public_key, expected_key_sha256):
    if not re.fullmatch('[0-9a-f]{64}', expected_key_sha256):
        raise ValueError('Supply a 64-digit externally trusted SHA256 public-key pin')
    material = Path(public_key).read_bytes()
    if hashlib.sha256(material).hexdigest() != expected_key_sha256:
        raise ValueError('The public key does not match the independent trusted pin')
    key = ser.load_pem_public_key(material)
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError('An Ed25519 verification key is required')
    sig = Path(signature).read_bytes()
    if len(sig) != 64:
        raise ValueError('Invalid Ed25519 detached signature size')
    payload = Path(artifact).read_bytes()
    key.verify(sig, payload)
    return hashlib.sha256(payload).hexdigest()


def sign(artifact, private_key, signature):
    """Low-level fixture primitive; publisher releases use release_sign.py."""
    key = ser.load_pem_private_key(Path(private_key).read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError('An externally managed Ed25519 signing key is required')
    signature = Path(signature)
    # Refuse overwriting a previous delivery signature.
    with signature.open('xb') as stream:
        stream.write(key.sign(Path(artifact).read_bytes()))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='operation', required=True)
    check = commands.add_parser('verify')
    check.add_argument('artifact', type=Path)
    check.add_argument('signature', type=Path)
    check.add_argument('--public-key', type=Path, required=True)
    check.add_argument('--trusted-key-sha256', required=True)
    args = parser.parse_args()
    digest = verify(args.artifact, args.signature, args.public_key, args.trusted_key_sha256)
    print('Verified Ed25519 signature. Artifact SHA256: ' + digest)
