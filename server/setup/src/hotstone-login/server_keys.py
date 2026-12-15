"""Root-owned server identity and validated public login key snapshots."""
import os
import json
from pathlib import Path
import stat

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from setup_config import CONFIG
from setup_system import write
from login_keys import public_line, fingerprint

HOST_KEY = CONFIG.parent / 'host_ed25519'
HOST_PUBLIC = CONFIG.parent / 'host_ed25519.pub'
LOGIN_PUBLIC = CONFIG.parent / 'authorized_key.pub'
LOGIN_BINDING = CONFIG.parent / 'authorized_key.json'


def trusted_file(path, *, private=False, owner=0):
    path = Path(path)
    for parent in (path.parent, *path.parent.parents):
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != owner or info.st_mode & 0o022:
            raise PermissionError('Untrusted server identity directory')
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        forbidden = 0o077 if private else 0o022
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner or info.st_mode & forbidden
                or info.st_nlink != 1):
            raise PermissionError('Untrusted server identity file')
        value = stream.read(16385)
    if len(value) > 16384:
        raise ValueError('Server identity file is too large')
    return value


def load_host(path=HOST_KEY):
    key = ser.load_ssh_private_key(trusted_file(path, private=True), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError('Root-owned Ed25519 host key required')
    return key


def load_login(path=LOGIN_PUBLIC):
    key = ser.load_ssh_public_key(trusted_file(path))
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError('Ed25519 login key required')
    return key


def load_login_for_user(user, path=LOGIN_BINDING):
    """One atomic snapshot binds the selected key to its reviewed Linux user.

    A listener still serving the previous configuration must never authorize
    a newly selected account's key as the previous account during a reload.
    """
    value = json.loads(trusted_file(path, private=True))
    if (not isinstance(value, dict) or set(value) != {'schema', 'user', 'public_key'}
            or type(value['schema']) is not int or value['schema'] != 1
            or value['user'] != user or not isinstance(value['public_key'], str)):
        raise PermissionError('Login key snapshot does not match the configured account')
    key = ser.load_ssh_public_key(value['public_key'].encode('ascii'))
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError('Ed25519 login key required')
    return key


def prepare(stage):
    if os.geteuid() != 0:
        raise PermissionError('Only root prepares the production server identity')
    if os.path.lexists(HOST_KEY):
        material = trusted_file(HOST_KEY, private=True)
        key = ser.load_ssh_private_key(material, password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError('Ed25519 host identity required')
    else:
        key = Ed25519PrivateKey.generate()
        material = key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.OpenSSH, ser.NoEncryption())
    write(stage / 'root-host-key', material, 0o600)
    public = public_line(key.public_key())
    return {'host': fingerprint(key.public_key()), 'host_public': public.decode().strip()}


def commit(stage, login_public, *, user):
    if os.geteuid() != 0:
        raise PermissionError('Only root installs server identities')
    material = trusted_file(stage / 'root-host-key', private=True)
    key = ser.load_ssh_private_key(material, password=None)
    login = ser.load_ssh_public_key(login_public)
    if not isinstance(login, Ed25519PublicKey) or public_line(login) == public_line(key.public_key()):
        raise ValueError('Separate host and login keys required')
    CONFIG.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    for parent in (CONFIG.parent, *CONFIG.parent.parents):
        info = parent.lstat()
        if info.st_uid != 0 or info.st_mode & 0o022 or not stat.S_ISDIR(info.st_mode):
            raise PermissionError('Untrusted server configuration directory')
    if HOST_KEY.exists() and trusted_file(HOST_KEY, private=True) != material:
        raise PermissionError('Server identity changed during setup')
    write(HOST_KEY, material, 0o600)
    write(HOST_PUBLIC, public_line(key.public_key()), 0o644)
    write(LOGIN_PUBLIC, public_line(login), 0o644)
    write(LOGIN_BINDING, json.dumps({'schema': 1, 'user': user,
                                    'public_key': public_line(login).decode().strip()}).encode(), 0o600)
