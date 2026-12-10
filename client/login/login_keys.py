"""Ed25519 identity files shared by the login client and enrollment tool."""
import base64
import hashlib
import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


def public_line(key):
    return key.public_bytes(ser.Encoding.OpenSSH, ser.PublicFormat.OpenSSH) + b"\n"


def public_file(path):
    with path.open("rb") as stream:
        content = stream.read(16385)
    if len(content) > 16384 or len(content.strip().splitlines()) != 1:
        raise ValueError(f"Expected a single public key in {path}")
    key = ser.load_ssh_public_key(content.strip())
    if not isinstance(key, Ed25519PublicKey):
        raise TypeError(f"Expected an Ed25519 public key in {path}")
    return key


def fingerprint(key):
    blob = base64.b64decode(public_line(key).split()[1], validate=True)
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def create_file(path, data):
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as stream:
        stream.write(data)


def generate(path, passphrase):
    public = Path(str(path) + ".pub")
    if public.exists():
        raise FileExistsError(public)
    key = Ed25519PrivateKey.generate()
    encryption = ser.BestAvailableEncryption(passphrase) if passphrase else ser.NoEncryption()
    create_file(path, key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.OpenSSH, encryption))
    try:
        create_file(public, public_line(key.public_key()))
    except BaseException:
        path.unlink()
        raise
    return key.public_key()
