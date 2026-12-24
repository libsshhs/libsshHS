"""Ed25519 identity files shared by the login client and enrollment tool."""
import base64
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


SK_ALGORITHM = b"sk-ssh-ed25519@openssh.com"
SK_APPLICATION = b"ssh:hotstone"


def _field(data):
    return len(data).to_bytes(4, "big") + data


@dataclass(frozen=True)
class SecurityKey:
    """A distinct SSH identity, including its relying party. Never coerce it to ssh-ed25519."""
    raw: bytes
    application: bytes = SK_APPLICATION

    def __post_init__(self):
        if type(self.raw) is not bytes or len(self.raw) != 32 or self.application != SK_APPLICATION:
            raise ValueError("Expected a HotStone Ed25519 security key.")

    @property
    def blob(self):
        return _field(SK_ALGORITHM) + _field(self.raw) + _field(self.application)


def login_public(data):
    if len(data) > 16384 or len(data.strip().splitlines()) != 1 or b"\0" in data:
        raise ValueError("Paste one public key line beginning with ssh-ed25519 or sk-ssh-ed25519@openssh.com.")
    line = data.strip()
    if line.startswith(SK_ALGORITHM + b" "):
        encoded = line.split(b" ", 2)[1]
        blob = base64.b64decode(encoded, validate=True)
        start = len(_field(SK_ALGORITHM)) + 4
        key = SecurityKey(blob[start:start + 32])
        if key.blob != blob or base64.b64encode(blob) != encoded:
            raise ValueError("Use an Ed25519-SK key created for ssh:hotstone.")
        return key
    if not line.startswith(b"ssh-ed25519 "):
        raise ValueError("Paste one public key line beginning with ssh-ed25519 or sk-ssh-ed25519@openssh.com.")
    key = ser.load_ssh_public_key(line)
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("Choose an Ed25519 key.")
    return key


def login_bytes(key):
    if isinstance(key, SecurityKey):
        return key.raw
    return key.public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)


def check_login_mode(key, fido2):
    if type(fido2) is not bool or isinstance(key, SecurityKey) != fido2:
        raise ValueError("The login key does not match the selected authentication mode.")


def public_line(key):
    if isinstance(key, SecurityKey):
        return SK_ALGORITHM + b" " + base64.b64encode(key.blob) + b"\n"
    return key.public_bytes(ser.Encoding.OpenSSH, ser.PublicFormat.OpenSSH) + b"\n"


def public_file(path):
    with path.open("rb") as stream:
        content = stream.read(16385)
    if len(content) > 16384 or len(content.strip().splitlines()) != 1:
        raise ValueError(f"Expected a single public key in {path}")
    if not content.strip().startswith(b"ssh-ed25519 "):
        raise TypeError(f"Expected an Ed25519 public key in {path}")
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
