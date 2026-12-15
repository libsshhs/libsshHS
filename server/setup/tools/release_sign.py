#!/usr/bin/env python3
"""Publisher signing with an external stable key and explicit key transitions.

This tool never creates a key, chooses a trust anchor, publishes a key or stores
a password. A caller supplies the previously trusted public-PEM SHA256 pin.
Only the publisher can establish that initial pin through an independent channel.
The release argument binds key-transition authorization. Raw artifact signatures
cover the artifact bytes; this tool does not parse a version manifest or prevent
rollback to another artifact signed by the same trusted key.
"""
import argparse
import getpass
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import warnings

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

PROJECT_ROOT = Path(__file__).resolve().parents[2]
PURPOSE = "hotstone-release-key-transition"


def _pin(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
        raise ValueError("Supply the externally trusted 64-digit public-PEM SHA256 pin")
    return value


def _release(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+_~:-]{0,127}", value):
        raise ValueError("Supply an explicit release identifier")
    return value


def _regular_bytes(path, *, private=False):
    """Open the actual file once; do not follow a substituted final symlink."""
    path = Path(path).absolute()
    if path.resolve(strict=True) != path:
        raise ValueError("Symlink paths are not accepted for signing inputs")
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        meta = os.fstat(stream.fileno())
        if not stat.S_ISREG(meta.st_mode):
            raise ValueError("Signing inputs must be regular files")
        if private:
            if meta.st_uid != os.geteuid() or stat.S_IMODE(meta.st_mode) & 0o077:
                raise ValueError("The private key must belong to the signer and have mode 0600 or stricter")
            directory = path.parent.stat()
            if directory.st_uid != os.geteuid() or stat.S_IMODE(directory.st_mode) & 0o077:
                raise ValueError("The private-key directory must belong to the signer and have mode 0700 or stricter")
            if meta.st_size > 65536:
                raise ValueError("The private-key file is unexpectedly large")
        return stream.read()


def _public(path):
    material = _regular_bytes(path)
    key = ser.load_pem_public_key(material)
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("An Ed25519 public key is required")
    return key, hashlib.sha256(material).hexdigest()


def _private(path, *, password=None, output_parent=None):
    resolved = Path(path).absolute().resolve(strict=True)
    forbidden = [PROJECT_ROOT]
    if output_parent is not None:
        forbidden.append(Path(output_parent).absolute().resolve())
    if any(resolved.is_relative_to(root) for root in forbidden):
        raise ValueError("Keep the private signing key outside the project and release-output directories")
    material = _regular_bytes(path, private=True)
    try:
        key = ser.load_pem_private_key(material, password=password)
    except (TypeError, ValueError) as exc:
        raise ValueError("Cannot unlock the signing key; supply the correct password through --password-fd") from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("An externally managed Ed25519 private key is required")
    return key


def _same_key(private, public):
    raw = lambda key: key.public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)
    if raw(private.public_key()) != raw(public):
        raise ValueError("The private signing key does not match the authorized public key")


def _transition_bytes(old_pin, new_pin, release):
    return (json.dumps({
        "schema": 1,
        "purpose": PURPOSE,
        "from_key_sha256": _pin(old_pin),
        "to_key_sha256": _pin(new_pin),
        "release": _release(release),
    }, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")


def authorize_public(public_key, trusted_key_sha256, release, *,
                     previous_public_key=None, transition=None, transition_signature=None):
    """Return the public key authorized by a stable pin or one signed transition."""
    trusted_key_sha256 = _pin(trusted_key_sha256)
    release = _release(release)
    current, current_pin = _public(public_key)
    extras = (previous_public_key, transition, transition_signature)
    if current_pin == trusted_key_sha256:
        if any(value is not None for value in extras):
            raise ValueError("A matching stable key must not also specify a transition")
        return current, current_pin
    if not all(value is not None for value in extras):
        raise ValueError("Changed signing key: a transition signed by the previously trusted key is required")
    previous, previous_pin = _public(previous_public_key)
    if previous_pin != trusted_key_sha256:
        raise ValueError("The previous public key does not match the independent trusted pin")
    payload = _regular_bytes(transition)
    expected = _transition_bytes(previous_pin, current_pin, release)
    if payload != expected:
        raise ValueError("The transition does not authorize this exact key and release")
    signature = _regular_bytes(transition_signature)
    if len(signature) != 64:
        raise ValueError("Invalid Ed25519 transition signature size")
    previous.verify(signature, payload)
    return current, current_pin


def _exclusive(path, payload):
    """Never replace a signature from a previous delivery."""
    path = Path(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW, 0o644)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def sign_release(artifact, signature, *, private_key, public_key, trusted_key_sha256,
                 release, password=None, previous_public_key=None, transition=None,
                 transition_signature=None):
    public, pin = authorize_public(public_key, trusted_key_sha256, release,
                                   previous_public_key=previous_public_key,
                                   transition=transition, transition_signature=transition_signature)
    key = _private(private_key, password=password, output_parent=Path(artifact).parent)
    _same_key(key, public)
    payload = _regular_bytes(artifact)
    signed = key.sign(payload)
    public.verify(signed, payload)
    _exclusive(signature, signed)
    return {"requested_release": release, "artifact_sha256": hashlib.sha256(payload).hexdigest(),
            "public_key_sha256": pin}


def verify_release(artifact, signature, *, public_key, trusted_key_sha256, release,
                   previous_public_key=None, transition=None, transition_signature=None):
    public, pin = authorize_public(public_key, trusted_key_sha256, release,
                                   previous_public_key=previous_public_key,
                                   transition=transition, transition_signature=transition_signature)
    signed = _regular_bytes(signature)
    if len(signed) != 64:
        raise ValueError("Invalid Ed25519 artifact signature size")
    payload = _regular_bytes(artifact)
    public.verify(signed, payload)
    return {"requested_release": release, "artifact_sha256": hashlib.sha256(payload).hexdigest(),
            "public_key_sha256": pin}


def create_transition(output, signature, *, previous_private_key, previous_public_key,
                      new_public_key, trusted_key_sha256, release, password=None):
    previous, previous_pin = _public(previous_public_key)
    if previous_pin != _pin(trusted_key_sha256):
        raise ValueError("The previous public key does not match the independent trusted pin")
    _, new_pin = _public(new_public_key)
    if new_pin == previous_pin:
        raise ValueError("A transition requires a different new key")
    key = _private(previous_private_key, password=password, output_parent=Path(output).parent)
    _same_key(key, previous)
    payload = _transition_bytes(previous_pin, new_pin, release)
    signed = key.sign(payload)
    previous.verify(signed, payload)
    if Path(output).exists() or Path(output).is_symlink():
        raise FileExistsError(output)
    _exclusive(signature, signed)
    try:
        _exclusive(output, payload)
    except BaseException:
        Path(signature).unlink(missing_ok=True)
        raise
    return {"release": release, "from_key_sha256": previous_pin, "to_key_sha256": new_pin}


def _password_from_fd(fd):
    if fd is None:
        return None
    if fd < 0:
        raise ValueError("The password file descriptor must be nonnegative")
    password = bytearray()
    while True:
        chunk = os.read(fd, 4097 - len(password))
        if not chunk:
            break
        password.extend(chunk)
        if len(password) > 4096:
            raise ValueError("The supplied password exceeds the input limit")
    # A single line ending is allowed for a secret supplied through a pipe.
    return bytes(password).removesuffix(b"\n").removesuffix(b"\r")


def _prompt_password():
    # getpass normally falls back to possibly echoed stdin when no safe TTY
    # exists. A publisher password must never silently take that path.
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            return getpass.getpass("Signing-key passphrase: ").encode("utf-8")
        except getpass.GetPassWarning as exc:
            raise ValueError("Hidden terminal input is unavailable; use --password-fd") from exc


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="operation", required=True)
    for operation in ("sign", "verify"):
        command = commands.add_parser(operation)
        command.add_argument("artifact", type=Path)
        command.add_argument("signature", type=Path)
        command.add_argument("--public-key", type=Path, required=True)
        command.add_argument("--trusted-key-sha256", required=True)
        command.add_argument("--release", required=True,
                             help="Expected key-transition release; does not validate artifact version or prevent rollback")
        command.add_argument("--previous-public-key", type=Path)
        command.add_argument("--transition", type=Path)
        command.add_argument("--transition-signature", type=Path)
        if operation == "sign":
            command.add_argument("--private-key", type=Path, required=True)
            password = command.add_mutually_exclusive_group()
            password.add_argument("--password-fd", type=int)
            password.add_argument("--ask-password", action="store_true")
    rotate = commands.add_parser("transition")
    rotate.add_argument("output", type=Path)
    rotate.add_argument("signature", type=Path)
    rotate.add_argument("--previous-private-key", type=Path, required=True)
    rotate.add_argument("--previous-public-key", type=Path, required=True)
    rotate.add_argument("--new-public-key", type=Path, required=True)
    rotate.add_argument("--trusted-key-sha256", required=True)
    rotate.add_argument("--release", required=True)
    password = rotate.add_mutually_exclusive_group()
    password.add_argument("--password-fd", type=int)
    password.add_argument("--ask-password", action="store_true")
    args = vars(parser.parse_args(argv))
    operation = args.pop("operation")
    try:
        if "password_fd" in args:
            password_fd = args.pop("password_fd")
            ask_password = args.pop("ask_password")
            args["password"] = (_prompt_password()
                                if ask_password else _password_from_fd(password_fd))
        if operation == "transition":
            result = create_transition(**args)
        elif operation == "sign":
            result = sign_release(**args)
        else:
            result = verify_release(**args)
    except (OSError, ValueError, InvalidSignature):
        # Do not log key material, password values or exception chains.
        parser.exit(1, "Signing verification failed. Check the trusted pin, key permissions, password FD and release-bound transition; existing outputs are never overwritten.\n")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
