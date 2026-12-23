#!/usr/bin/python3
"""One authenticated HotStone exec session, driven by the packaged C ABI."""

import argparse
import base64
import ctypes as C
import errno
import getpass
import hashlib
import ipaddress
import os
import runpy
import select
import socket
import sqlite3
import stat
import struct
import subprocess
import sys
import sysconfig
import threading
import time
import warnings
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from contextlib import ExitStack, closing, contextmanager
from pathlib import Path

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

USER = b"hotstone"
COMMAND = b"hotstone-test"
OUTPUT = b"HotStone SSH test OK\r\n"
KEY = C.c_ubyte * 32


class Config(C.Structure):
    _fields_ = [
        ("size", C.c_size_t),
        ("user", C.c_char_p),
        ("command", C.c_char_p),
        ("host_key", KEY),
        ("user_key", KEY),
        ("host_known", C.c_uint32),
    ]


class Policy(C.Structure):
    _fields_ = [
        ("size", C.c_size_t),
        ("kex_mask", C.c_uint32),
        ("cipher_mask", C.c_uint32),
        ("flags", C.c_uint32),
        ("auth_attempts", C.c_uint32),
        ("rekey_bytes", C.c_uint64),
    ]


class Event(C.Structure):
    _fields_ = [("data", C.c_void_p), ("length", C.c_size_t), ("value", C.c_uint32)]


class Transport(C.Structure):
    _fields_ = [("size", C.c_size_t), ("exchanges", C.c_uint32), ("kex", C.c_uint32),
                ("c2s", C.c_uint32), ("s2c", C.c_uint32), ("strict", C.c_uint32)]


def load_api(path=None):
    if path is None:
        if os.name == "nt":
            path = Path(__file__).with_name("sshhs_server.dll")
        else:
            folder = Path("/usr/lib") / sysconfig.get_config_var("MULTIARCH")
            path = folder / "libsshhs_server.so.1"
            if not path.exists():
                path = folder / "libsshhs_server.so"
    lib = C.CDLL(str(path.resolve(strict=True)))
    handle = C.c_void_p
    for name, result, args in (
        ("abi_version", C.c_uint32, []),
        ("new", handle, []),
        ("free", None, [handle]),
        ("configure", C.c_int32, [handle, C.POINTER(Policy)]),
        ("start", C.c_int32, [handle, C.POINTER(Config)]),
        ("next", C.c_int32, [handle, C.POINTER(Event)]),
        ("reply", C.c_int32, [handle, C.c_void_p, C.c_size_t]),
    ):
        fn = getattr(lib, "libsshHS_server_" + name)
        fn.restype = result
        fn.argtypes = args
    if lib.libsshHS_server_abi_version() != 1:
        raise RuntimeError("HotStone server ABI 1 required")
    return lib


def raw(key):
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def fingerprint(key):
    line = key.public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
    )
    digest = hashlib.sha256(base64.b64decode(line.split()[1])).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


def windows_function(dll, name, result, *args):
    fn = getattr(dll, name)
    fn.restype = result
    fn.argtypes = args
    return fn


@contextmanager
def windows_process_token():
    """Query the process token that the listener and its worker threads will use."""
    from ctypes import wintypes as W

    adv = C.WinDLL("advapi32", use_last_error=True)
    kernel = C.WinDLL("kernel32", use_last_error=True)
    ptr = C.c_void_p
    current = windows_function(kernel, "GetCurrentProcess", W.HANDLE)
    close = windows_function(kernel, "CloseHandle", W.BOOL, W.HANDLE)
    token_open = windows_function(adv, "OpenProcessToken", W.BOOL, W.HANDLE, W.DWORD, C.POINTER(ptr))
    token_info = windows_function(adv, "GetTokenInformation", W.BOOL, W.HANDLE, W.DWORD,
                                  ptr, W.DWORD, C.POINTER(W.DWORD))
    token = ptr()
    if not token_open(current(), 0x0008, C.byref(token)):  # TOKEN_QUERY
        raise C.WinError(C.get_last_error())
    try:
        yield token, token_info
    finally:
        close(token)


def require_unprivileged_listener():
    """The exec-only test host has no operation that requires elevated rights."""
    message = "Start the test server as an unprivileged user"
    if os.name == "nt":
        from ctypes import wintypes as W
        with windows_process_token() as (token, info):
            elevated, size = W.DWORD(), W.DWORD()
            if not info(token, 20, C.byref(elevated), C.sizeof(elevated), C.byref(size)):  # TokenElevation
                raise C.WinError(C.get_last_error())
            if size.value != C.sizeof(elevated):
                raise RuntimeError("Could not verify process token elevation")
            if elevated.value:
                raise PermissionError(message)
        return

    uids = os.getresuid() if hasattr(os, "getresuid") else (os.getuid(), os.geteuid())
    gids = os.getresgid() if hasattr(os, "getresgid") else (os.getgid(), os.getegid())
    if 0 in (*uids, *gids, *os.getgroups()):
        raise PermissionError(message)
    if sys.platform.startswith("linux"):
        fields = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines() if ":" in line)
        for field in ("CapInh", "CapPrm", "CapEff", "CapAmb"):
            if field not in fields:
                raise RuntimeError(f"Could not verify process capabilities ({field})")
            if int(fields[field], 16):
                raise PermissionError(message)
        prctl = C.CDLL(None, use_errno=True).prctl
        prctl.argtypes = [C.c_int, C.c_ulong, C.c_ulong, C.c_ulong, C.c_ulong]
        prctl.restype = C.c_int
        if prctl(38, 1, 0, 0, 0) != 0:  # PR_SET_NO_NEW_PRIVS, inherited by all workers
            code = C.get_errno()
            raise OSError(code, os.strerror(code))


def check_windows_host_key(fd):
    """Check the owner and DACL on the same file handle from which the key is read."""
    import msvcrt
    from ctypes import wintypes as W

    adv = C.WinDLL("advapi32", use_last_error=True)
    kernel = C.WinDLL("kernel32", use_last_error=True)
    ptr = C.c_void_p
    out = C.POINTER(ptr)

    security = windows_function(adv, "GetSecurityInfo", W.DWORD, W.HANDLE, W.DWORD, W.DWORD, out, out, out, out, out)
    convert = windows_function(adv, "ConvertSidToStringSidW", W.BOOL, ptr, out)
    get_ace = windows_function(adv, "GetAce", W.BOOL, ptr, W.DWORD, out)
    free = windows_function(kernel, "LocalFree", ptr, ptr)

    def sid_text(sid):
        value = ptr()
        if not convert(sid, C.byref(value)):
            raise C.WinError(C.get_last_error())
        try:
            return C.wstring_at(value)
        finally:
            free(value)

    with windows_process_token() as (token, token_info):
        needed = W.DWORD()
        token_info(token, 1, None, 0, C.byref(needed))  # TokenUser
        if not needed.value:
            raise C.WinError(C.get_last_error())
        user = C.create_string_buffer(needed.value)
        if not token_info(token, 1, user, needed.value, C.byref(needed)):
            raise C.WinError(C.get_last_error())
        trusted = {sid_text(ptr.from_buffer(user)), "S-1-5-18", "S-1-5-32-544"}

    owner, dacl, descriptor = ptr(), ptr(), ptr()
    error = security(msvcrt.get_osfhandle(fd), 1, 0x5, C.byref(owner), None,
                     C.byref(dacl), None, C.byref(descriptor))  # file, OWNER | DACL
    if error:
        raise C.WinError(error)
    try:
        if not dacl or not owner or sid_text(owner) not in trusted:
            raise ValueError("Host key needs a private Windows owner and DACL")
        # ACL.AceCount follows the two revision bytes and AclSize.
        count = W.WORD.from_address(dacl.value + 4).value
        for index in range(count):
            ace = ptr()
            if not get_ace(dacl, index, C.byref(ace)):
                raise C.WinError(C.get_last_error())
            kind, flags = (C.c_ubyte * 2).from_address(ace.value)
            if flags & 0x08 or kind in (1, 6, 10, 12):  # inherit-only or deny
                continue
            if kind != 0:  # Fail closed for nonstandard grant types.
                raise ValueError("Unsupported Windows host key access rule")
            rights = W.DWORD.from_address(ace.value + 4).value
            # Generic access, data read/write/append, delete, WRITE_DAC and WRITE_OWNER.
            if rights & 0xF00D0007 and sid_text(ace.value + 8) not in trusted:
                raise ValueError("Windows host key grants access to another account")
    finally:
        free(descriptor)


def read_host_key(path):
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        identity = os.fstat(stream.fileno())
        mode = identity.st_mode
        if os.name == "posix" and identity.st_uid != os.geteuid():
            raise ValueError("Host key must belong to the service account")
        if not stat.S_ISREG(mode):
            raise ValueError("Host key must be a regular file")
        if os.name == "posix" and mode & 0o077:
            raise ValueError("Host key must be private to its owner (chmod 600)")
        if os.name == "nt":
            check_windows_host_key(stream.fileno())
        data = stream.read(16385)
    if len(data) > 16384:
        raise ValueError("Host key file exceeds 16 KiB")
    return data


def read_passphrase():
    if sys.stdin.isatty():
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            try:
                return getpass.getpass("Host key passphrase: ").encode("utf-8")
            except EOFError:
                raise ValueError("Expected a host key passphrase") from None
            except getpass.GetPassWarning:
                raise ValueError("Could not disable terminal echo") from None
    line = sys.stdin.buffer.readline(16387)
    if not line:
        raise ValueError("Expected a host key passphrase on standard input")
    return line.removesuffix(b"\n").removesuffix(b"\r")


@contextmanager
def host_identity(lib, path, ask):
    if path is None:
        key = Ed25519PrivateKey.generate()
        yield key.public_key(), key.sign
        return
    data = read_host_key(path)
    if not hasattr(lib, "libsshHS_server_key_import"):
        if ask:
            raise ValueError("Encrypted host keys require libsshHS 0.4.0 or later")
        try:
            key = serialization.load_ssh_private_key(data, password=None)
        except (TypeError, ValueError, UnsupportedAlgorithm):
            raise ValueError("Expected an unencrypted OpenSSH Ed25519 host key") from None
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("An Ed25519 private host key is required")
        yield key.public_key(), key.sign
        return

    lib.libsshHS_server_key_import.argtypes = [
        C.c_char_p, C.c_size_t, C.c_char_p, C.c_size_t, C.c_uint32, C.POINTER(C.c_void_p), C.POINTER(C.c_ubyte)
    ]
    lib.libsshHS_server_key_sign.argtypes = [C.c_void_p, C.c_char_p, C.c_size_t, C.POINTER(C.c_ubyte)]
    lib.libsshHS_server_key_free.argtypes = [C.c_void_p]
    lib.libsshHS_server_key_free.restype = None
    handle, public = C.c_void_p(), KEY()
    password = read_passphrase() if ask else b""
    rc = lib.libsshHS_server_key_import(data, len(data), password, len(password), 0, C.byref(handle), public)
    del data, password
    if rc == -13:
        raise ValueError("Could not unlock host key" if ask else "Use --ask-passphrase or an unencrypted host key")
    if rc == -14:
        raise ValueError("Host key exceeds import limits (16 KiB file, 64 bcrypt rounds, 64-byte salt)")
    if rc:
        raise ValueError(f"OpenSSH Ed25519 host key import failed ({rc})")
    try:
        def sign(message):
            signature = (C.c_ubyte * 64)()
            if lib.libsshHS_server_key_sign(handle, message, len(message), signature):
                raise RuntimeError("Host signature failed")
            return bytes(signature)
        yield Ed25519PublicKey.from_public_bytes(bytes(public)), sign
    finally:
        lib.libsshHS_server_key_free(handle)


def receive_exact(peer, length):
    data = bytearray()
    while len(data) < length:
        part = peer.recv(length - len(data))
        if not part:
            raise ConnectionError("Host signer closed the connection")
        data.extend(part)
    return bytes(data)


def bind_signer_parent(parent):
    import signal
    # Set after the uid change. Check the original parent to close the startup race.
    prctl = C.CDLL(None, use_errno=True).prctl
    prctl.argtypes = [C.c_int, C.c_ulong, C.c_ulong, C.c_ulong, C.c_ulong]
    if prctl(1, signal.SIGTERM, 0, 0, 0) != 0 or os.getppid() != parent:
        raise RuntimeError("Host signer unavailable")


@contextmanager
def worker_identity(fd):
    with socket.socket(fileno=fd) as peer:
        peer.settimeout(5)
        public = Ed25519PublicKey.from_public_bytes(receive_exact(peer, 32))
        lock = threading.Lock()

        def sign(digest):
            if len(digest) not in (32, 64):
                raise ValueError("Invalid SSH exchange hash length")
            with lock:
                peer.sendall(bytes([len(digest)]) + digest)
                signature = receive_exact(peer, 64)
            public.verify(signature, digest)
            return signature

        yield public, sign


def monitor_host_key(path, password):
    data = read_host_key(path)
    lines = data.strip().splitlines()
    if (len(lines) < 3 or lines[0] != b"-----BEGIN OPENSSH PRIVATE KEY-----"
            or lines[-1] != b"-----END OPENSSH PRIVATE KEY-----"):
        raise ValueError("Expected an OpenSSH private host key")
    blob = base64.b64decode(b"".join(lines[1:-1]), validate=True)
    magic = b"openssh-key-v1\x00"
    if not blob.startswith(magic):
        raise ValueError("Invalid host key header")
    def field(buf):
        if len(buf) < 4:
            raise ValueError("Incomplete host key header")
        n = int.from_bytes(buf[:4], "big")
        if n > len(buf) - 4:
            raise ValueError("Invalid host key field size")
        return buf[4:4 + n], buf[4 + n:]
    cipher, tail = field(memoryview(blob)[len(magic):])
    kdf, tail = field(tail)
    options, _ = field(tail)
    if cipher == b"aes256-ctr" and kdf == b"bcrypt":
        salt, rounds = field(options)
        if len(rounds) != 4 or not 1 <= int.from_bytes(rounds, "big") <= 64 or not 1 <= len(salt) <= 64:
            raise ValueError("Host key exceeds bcrypt import limits")
    elif cipher != b"none" or kdf != b"none" or options:
        raise ValueError("Unsupported host key encryption")
    if password is not None and len(password) > 16384:
        raise ValueError("Host key passphrase too long")
    key = serialization.load_ssh_private_key(data, password=password)
    if not isinstance(key, Ed25519PrivateKey):
        raise TypeError("An Ed25519 host key is required")
    return key


def signing_monitor(args):
    import pwd
    if os.getuid() != 0 or os.geteuid() != 0:
        raise PermissionError("--worker-user requires a root-owned signing monitor")
    try:
        account = pwd.getpwnam(args.worker_user)
    except KeyError:
        raise ValueError("Unknown worker account") from None
    if not account.pw_uid or not account.pw_gid:
        raise ValueError("Choose a non-root worker account and group")
    if args.host_key:
        password = read_passphrase() if args.ask_passphrase else None
        key = monitor_host_key(args.host_key, password)
    else:
        key = Ed25519PrivateKey.generate()
    with ExitStack() as stack:
        monitor, worker = socket.socketpair()
        stack.enter_context(monitor)
        stack.enter_context(worker)
        # The child receives only public configuration, a private IPC fd and standard output/error.
        command = [sys.executable, "-I", "-B", str(Path(__file__).resolve()),
                   "--signer-fd", str(worker.fileno()), "--signer-parent", str(os.getpid()),
                   "--port", str(args.port), "--listen", str(args.listen)]
        for field in ("library", "public_key", "security_key", "user_ca", "sk_counter_db", "sftp_root",
                      "revoke_certificate", "revoke_key_certificate", "revoke_serial_certificate"):
            value = getattr(args, field)
            for path in (value if isinstance(value, list) else [value] if value else []):
                command.extend(["--" + field.replace("_", "-"), str(path.absolute())])
        if args.forward_bind_address is not None:
            command.extend(["--forward-bind-address", str(args.forward_bind_address)])
        for field in ("direct_tcp", "listen_tcp", "direct_unix", "listen_unix"):
            selected = getattr(args, field)
            if selected:
                command.extend(["--" + field.replace("_", "-"), *(selected if isinstance(selected, list) else [str(selected)])])
        command.extend(["--completed-connections", str(args.completed_connections)])
        for name, public_key, profile in args.session_account:
            command.extend(["--session-account", name, str(Path(public_key).absolute()), profile])
        for name, keyfile, root, access in args.sftp_account:
            command.extend(["--sftp-account", name, str(Path(keyfile).absolute()), str(Path(root).absolute()), access])
        for field in ("require_uv", "account_permit_port_forwarding", "account_permit_pty",
                      "interactive", "parallel_exec", "remote_forward", "agent_forward", "sftp_read_only"):
            if getattr(args, field):
                command.append("--" + field.replace("_", "-"))
        with subprocess.Popen(command, user=account.pw_uid, group=account.pw_gid, extra_groups=(),
                              pass_fds=(worker.fileno(),), cwd="/", umask=0o077,
                              env={"PATH": os.defpath, "HOME": account.pw_dir},
                              stdin=subprocess.DEVNULL) as child:
            worker.close()
            try:
                monitor.sendall(raw(key.public_key()))
                while header := monitor.recv(1):
                    if header[0] not in (32, 64):
                        raise ValueError("Invalid host-signing request")
                    monitor.settimeout(5)
                    monitor.sendall(key.sign(receive_exact(monitor, header[0])))
                    monitor.settimeout(None)
                return child.wait(timeout=5)
            finally:
                monitor.close()
                if child.poll() is None:
                    child.kill()


def revoked_user_certificates(paths, ca):
    if len(paths) > 65536:
        raise ValueError("Too many revoked certificates (maximum 65536)")
    entries = []
    for mode, path in paths:
        with path.open("rb") as stream:
            data = stream.read(65537)
        try:
            if len(data.splitlines()) != 1 or len(data) > 65536:
                raise ValueError
            algorithm, encoded, *_ = data.split()
            if algorithm != b"ssh-ed25519-cert-v01@openssh.com":
                raise ValueError
            wire = base64.b64decode(encoded, validate=True)
            cert = serialization.load_ssh_public_identity(data)
            if (not isinstance(cert, serialization.SSHCertificate)
                    or cert.type != serialization.SSHCertificateType.USER
                    or not isinstance(cert.signature_key(), Ed25519PublicKey)
                    or raw(cert.signature_key()) != raw(ca)):
                raise ValueError
            cert.verify_cert_signature()
        except (ValueError, InvalidSignature, UnsupportedAlgorithm):
            raise ValueError(f"{path}: expected one Ed25519 user certificate signed by the configured CA") from None
        if mode == "key":
            wire = b"libsshHS revoked key\0" + raw(cert.public_key())
        elif mode == "serial":
            wire = b"libsshHS revoked serial\0" + raw(ca) + cert.serial.to_bytes(8, "big")
        entries.append(KEY.from_buffer_copy(hashlib.sha256(wire).digest()))
    return (KEY * len(entries))(*entries)


def read_security_key(data):
    algorithm = b"sk-ssh-ed25519@openssh.com"
    parts = data.split()
    if len(parts) < 2 or parts[0] != algorithm:
        raise ValueError("Expected an OpenSSH Ed25519 security key")
    blob = base64.b64decode(parts[1], validate=True)
    fields = []
    for _ in range(3):
        size = int.from_bytes(blob[:4], "big")
        if len(blob) < 4 + size:
            raise ValueError("Incomplete OpenSSH security key")
        fields.append(blob[4:4 + size])
        blob = blob[4 + size:]
    name, key, app = fields
    if (blob or name != algorithm or len(key) != 32 or not app.startswith(b"ssh:")
            or len(app) > 255 or any(c < 33 or c > 126 for c in app)):
        raise ValueError("Invalid OpenSSH Ed25519 security key or application")
    return Ed25519PublicKey.from_public_bytes(key), app


class SecurityKeyPolicy:
    def __init__(self, db, public, application, require_uv):
        self.db = db
        self.lock = threading.Lock()
        self.public = raw(public)
        self.application = application
        self.require_uv = require_uv
        db.execute("""CREATE TABLE IF NOT EXISTS sk_counters (
            account BLOB NOT NULL, application BLOB NOT NULL, public BLOB NOT NULL,
            counter INTEGER NOT NULL, PRIMARY KEY (account, application, public))""")

    def accept_counter(self, counter):
        # Commit before authentication succeeds, including when two sessions race.
        # Without a recorded counter there is no login, but the listener stays up.
        try:
            with self.lock:
                return self._record(counter)
        except sqlite3.DatabaseError as exc:  # Also covers a damaged database file.
            # The low byte is the primary result code: 5 is BUSY and 6 is LOCKED.
            busy = getattr(exc, "sqlite_errorcode", 0) & 0xFF in (5, 6) or "locked" in str(exc)
            reason = "busy" if busy else "UNUSABLE, check the counter database"
            print(f"Login denied: counter database {reason} ({exc})", file=sys.stderr, flush=True)
            return False

    def _record(self, counter):
        with self.db:
            changed = self.db.execute("""INSERT INTO sk_counters VALUES (?, ?, ?, ?)
                ON CONFLICT(account, application, public) DO UPDATE SET counter=excluded.counter
                WHERE excluded.counter > sk_counters.counter
                   OR (excluded.counter=0 AND sk_counters.counter=0)""",
                (USER, self.application, self.public, counter))
            return changed.rowcount == 1


class ParallelExec:
    """Fixed test handlers. Each channel retains a command and a byte offset."""
    stream = b"hotstone-stream"
    size = 8 * 1024 * 1024
    pattern = bytes(range(256))

    def __init__(self, lib, ctx, agent=False):
        self.active = {}
        self.forward = None
        self.agent_permits = set()
        self.agent_channel = None
        # An approved handler delivered all of its data and its exit status.
        self.completed = False
        self.finishing = set()
        self.lib, self.ctx = lib, ctx
        names = [COMMAND, self.stream]
        if agent:
            names.append(b"hotstone-agent-count")
        commands = (C.c_char_p * len(names))(*names)
        if lib.libsshHS_server_set_exec_channels(ctx, commands, len(names), 16384):
            raise RuntimeError("Could not configure parallel exec")

    def event(self, kind, event):
        ident = event.value
        data = C.string_at(event.data, event.length)
        if kind == 13:
            if self.active and self.lib.libsshHS_server_request_rekey(self.ctx):
                raise RuntimeError("Could not request rekey")
            self.active[ident] = (data, 0)
            if (self.forward and data == self.forward.command and ident in self.agent_permits
                    and self.agent_channel is None):
                self.agent_channel = ident
                self.forward.start(data)
            print(f"Exec {ident} {data.decode()}", flush=True)
            return b""
        if kind == 17:
            self.active.pop(ident, None)
            self.agent_permits.discard(ident)
            if self.agent_channel == ident:
                self.agent_channel = None
            if ident in self.finishing:
                self.finishing.remove(ident)
                self.completed = True
            info = Transport(size=C.sizeof(Transport))
            if self.lib.libsshHS_server_transport_info_v2(self.ctx, C.byref(info)):
                raise RuntimeError("Could not read transport info")
            print(f"Closed {ident} exchanges={info.exchanges}", flush=True)
            return b""
        cap = int.from_bytes(data, "big")
        command, offset = self.active[ident]
        if self.forward and command == self.forward.command:
            count = None
            if ident == self.agent_channel:
                if self.forward.job.is_alive():
                    return b""
                count = self.forward.result
            output = b"Agent unavailable\n" if count is None else f"Agent identities: {count}\n".encode()
            if offset == len(output):
                self.finishing.add(ident)
                return struct.pack(">BI", 0, int(count is None))
            chunk = output[offset:offset + cap]
            self.active[ident] = (command, offset + len(chunk))
            return b"\x01" + chunk if chunk else b""
        is_stream = command == self.stream
        length = self.size if is_stream else len(OUTPUT)
        tail = b"stream complete\n" if is_stream else b""
        if offset == length + len(tail):
            self.finishing.add(ident)
            return struct.pack(">BI", 0, 23 if is_stream else 0)
        if not cap:
            print(f"Window exhausted {ident} offset={offset}", flush=True)
            return b""
        if offset < length:
            n = min(cap, length - offset)
            start = offset % 256
            chunk = ((self.pattern * ((start + n + 255) // 256))[start:start + n]
                     if is_stream else OUTPUT[offset:offset + n])
            stream = 1
        else:
            chunk = tail[offset-length:offset-length+cap]
            stream = 2
        self.active[ident] = (command, offset + len(chunk))
        return bytes([stream]) + chunk


class DemoTerminal:
    """Application-defined shell or binary echo subsystem for one authenticated channel."""
    def __init__(self, service, size):
        self.service = service
        self.size = size
        self.line = bytearray()
        self.output = bytearray()
        self.credit = 0
        self.exit = None
        self.reported = False
        self.after_cr = False
        if service == 1:
            self.output.extend(b"HotStone terminal (help, size, exit)\r\n> ")
        elif service == 2:
            self.output.extend(OUTPUT)
            self.exit = 0

    def input(self, data):
        if self.exit is not None:
            return
        self.credit += len(data)
        if self.service == 3:
            self.output.extend(data)
            return
        for ch in data:
            if self.after_cr and ch == 10:
                self.after_cr = False
                continue
            self.after_cr = ch == 13
            if ch in (10, 13):
                command = bytes(self.line).strip()
                self.line.clear()
                self.output.extend(b"\r\n")
                if command == b"exit":
                    self.exit = 0
                    break
                if command == b"size":
                    cols, rows, _, _ = self.size
                    self.output.extend(f"{cols}x{rows}\r\n".encode())
                elif command == b"help":
                    self.output.extend(b"help, size, exit\r\n")
                elif command:
                    self.output.extend(b"Unknown command\r\n")
                self.output.extend(b"> ")
            elif ch in (8, 127) and self.line:
                self.line.pop()
                self.output.extend(b"\b \b")
            elif ch == 3:
                self.line.clear()
                self.output.extend(b"^C\r\n> ")
            elif ch == 4 and not self.line:
                self.exit = 0
                break
            elif 32 <= ch < 127:
                if len(self.line) == 1024:
                    self.output.extend(b"\r\nLine too long\r\n")
                    self.exit = 1
                    break
                self.line.append(ch)
                self.output.append(ch)


class InteractiveSessions:
    def __init__(self, lib, ctx, accounts=None):
        self.sizes = {}
        self.active = {}
        self.completed = False
        self.accounts = accounts
        self.profile = None if accounts else "terminal"
        if lib.libsshHS_server_set_session_handler(ctx, 32768):
            raise RuntimeError("Could not register session handler")

    def release(self):
        for ident, terminal in self.active.items():
            if terminal.credit and not terminal.output and terminal.exit is None:
                credit, terminal.credit = terminal.credit, 0
                return struct.pack(">II", ident, credit)
        return b""

    def event(self, kind, event):
        ident = event.value
        data = C.string_at(event.data, event.length)
        if kind == 41:  # AUTHENTICATED_ACCOUNT, after proof of key possession
            if data == USER:
                self.profile = "terminal"
            elif data in self.accounts:
                self.profile = self.accounts[data][1]
            return bytes([self.profile is not None])
        if kind == 31:  # PTY
            if self.profile != "terminal":
                return b"\x00"
            name_len = int.from_bytes(data[:4], "big")
            self.sizes[ident] = struct.unpack_from(">4I", data, 4 + name_len)
            return b"\x01"
        if kind == 32:  # RESIZE
            self.sizes[ident] = struct.unpack(">4I", data)
            if ident in self.active:
                self.active[ident].size = self.sizes[ident]
            return b""
        if kind == 33:  # SERVICE
            service, argument = data[0], data[1:]
            if (self.profile is None or self.profile == "echo" and service != 3
                    or (service, argument) not in ((1, b""), (2, COMMAND), (3, b"hotstone-echo"))):
                return b"\x00"
            self.active[ident] = DemoTerminal(service, self.sizes.get(ident, (0, 0, 0, 0)))
            return b"\x01"
        if kind == 17:  # FINISHED, also received for rejected requests
            self.sizes.pop(ident, None)
            state = self.active.pop(ident, None)
            self.completed |= state is not None and state.reported
            return b""
        terminal = self.active[ident]
        if kind == 34:  # STDIN
            terminal.input(data)
            return b""
        if kind == 35:  # peer EOF
            if terminal.exit is None:
                terminal.exit = 0
            return b""
        if kind != 14:
            raise RuntimeError(f"Unexpected terminal event {kind}")
        capacity = int.from_bytes(data, "big")
        if terminal.output:
            if not capacity:
                return b""
            chunk = terminal.output[:capacity]
            del terminal.output[:len(chunk)]
            return b"\x01" + chunk
        if terminal.exit is not None:
            terminal.reported = True
            return struct.pack(">BI", 0, terminal.exit)
        return b""


@contextmanager
def session_context(lib, host, login_key, use_user_ca, revoked, account_permissions, security_key, parallel,
                    sftp=False, forward=None, agent=False, interactive=False, accounts=None, endpoint=None):
    ctx = lib.libsshHS_server_new()
    if not ctx:
        raise MemoryError("Could not allocate SSH context")
    try:
        channels = None
        if interactive:
            channels = InteractiveSessions(lib, ctx, accounts)
        elif parallel or endpoint:
            channels = ParallelExec(lib, ctx, agent)
        if endpoint:
            kind, name, port = endpoint
            if lib.libsshHS_server_set_forward_endpoint(ctx, kind, name, len(name), port):
                raise ValueError("Could not configure the forwarding endpoint")
        if sftp and lib.libsshHS_server_set_sftp(ctx):
            raise RuntimeError("Could not configure SFTP subsystem")
        for name, (key, _) in (accounts or {}).items():
            if lib.libsshHS_server_add_session_account(ctx, name, KEY.from_buffer_copy(key)):
                raise ValueError("Invalid or duplicate SSH account name or key")
        if forward is not None and lib.libsshHS_server_set_remote_forward(ctx, forward, len(forward)):
            raise RuntimeError("Could not configure TCP forwarding")
        if agent and lib.libsshHS_server_set_agent_forward(ctx):
            raise RuntimeError("Could not configure agent forwarding")
        cfg = Config(
            C.sizeof(Config),
            USER,
            b"hotstone-agent-count" if agent else COMMAND,
            KEY.from_buffer_copy(raw(host)),
            KEY() if use_user_ca else KEY.from_buffer_copy(raw(login_key)),
            1,
        )
        policy = Policy(size=C.sizeof(Policy))
        if lib.libsshHS_server_configure(ctx, C.byref(policy)):
            raise RuntimeError("Could not configure SSH context")
        if use_user_ca:
            if revoked and lib.revocation_setter(ctx, revoked, len(revoked)):
                raise RuntimeError("Could not configure certificate revocation")
            ca = KEY.from_buffer_copy(raw(login_key))
            if hasattr(lib, "libsshHS_server_start_user_certificate_with_policy"):
                rc = lib.libsshHS_server_start_user_certificate_with_policy(ctx, C.byref(cfg), ca, account_permissions)
            else:
                rc = lib.libsshHS_server_start_user_certificate(ctx, C.byref(cfg), ca)
        else:
            if security_key is not None:
                app = security_key.application
                if lib.libsshHS_server_set_security_key(ctx, app, len(app), security_key.require_uv):
                    raise RuntimeError("Could not configure SSH security key")
            rc = lib.libsshHS_server_start(ctx, C.byref(cfg))
        if rc:
            raise RuntimeError(f"Could not start SSH context ({rc})")
        yield ctx, channels
    finally:
        lib.libsshHS_server_free(ctx)


def session(lib, conn, sign, setup, use_user_ca, security_key, files=None, forward=None, shutdown=None):
    with session_context(*setup) as (ctx, channels):
        if isinstance(channels, ParallelExec) and forward and forward.agent:
            channels.forward = forward
        started = time.monotonic()
        deadline = started + 20
        event = Event()
        incoming = memoryview(b"")
        executed = False
        draining = False
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Session timed out")
            conn.settimeout(remaining)
            kind = lib.libsshHS_server_next(ctx, C.byref(event))
            if kind <= 0:
                # A clean disconnect alone is not a completed test.
                completed = executed or bool(channels and channels.completed) or bool(forward and forward.completed)
                return -9 if kind == 0 and not completed else kind
            answer = b""
            if kind == 1:  # READ
                if not incoming:
                    incoming = memoryview(conn.recv(65536))
                    if not incoming:
                        return -9
                answer = incoming[:event.length].tobytes()
                incoming = incoming[event.length:]
            elif kind == 2:  # WRITE
                conn.sendall(C.string_at(event.data, event.length))
            elif kind == 3:  # SIGN
                answer = sign(C.string_at(event.data, event.length))
            elif kind == 5:  # EXEC
                deadline = started + 120
                agent = forward is not None and forward.agent
                if C.string_at(event.data, event.length) != (forward.command if agent else COMMAND):
                    raise RuntimeError("Unexpected exec request")
                executed = True
                output, status = OUTPUT, 0
                if agent:
                    if forward.result is None:
                        output, status = b"Agent unavailable\n", 1
                    else:
                        output = f"Agent identities: {forward.result}\n".encode()
                answer = struct.pack(">II", status, len(output)) + output + struct.pack(">I", 0)
            elif kind == 8:  # POLL_INPUT
                if incoming or select.select([conn], [], [], 0)[0]:
                    answer = b"\x01"
            elif kind == 10 and use_user_ca:  # USER_CERTIFICATE
                # The example authorizes the configured account and fixed command.
                answer = b"\x01"
            elif kind == 12 and security_key is not None:  # SECURITY_KEY_COUNTER
                if event.length != 4:
                    raise RuntimeError("Invalid security-key counter event")
                counter = int.from_bytes(C.string_at(event.data, 4), "big")
                answer = bytes([security_key.accept_counter(counter)])
            elif kind in (13, 14, 17, 31, 32, 33, 34, 35, 41) and channels:
                deadline = time.monotonic() + 120 if isinstance(channels, InteractiveSessions) else started + 120
                answer = channels.event(kind, event)
            elif kind == 18 and channels:
                answer = channels.release() if isinstance(channels, InteractiveSessions) else b""
                if not answer:
                    while True:
                        if shutdown is not None and shutdown.is_set() and not draining:
                            draining = True
                            answer = b"\x02"
                            break
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise TimeoutError("Session channel timed out")
                        interval = min(remaining, .1) if shutdown is not None else remaining
                        if incoming or select.select([conn], [], [], interval if event.value else 0)[0]:
                            answer = b"\x01"
                            break
                        if not event.value:
                            break
            elif kind == 41 and files is not None:
                answer = bytes([files.select(C.string_at(event.data, event.length))])
            elif kind == 19 and files is not None:
                deadline = time.monotonic() + 120
                executed = True
                answer = files.reply(C.string_at(event.data, event.length))
            elif (22 <= kind <= 27 or kind in (49, 50, 51)) and forward is not None:
                deadline = time.monotonic() + 120
                answer = forward.event(kind, event.value, C.string_at(event.data, event.length), conn,
                                       bool(incoming), min(remaining, 120))
            elif kind == 28 and forward is not None and forward.agent:
                answer = forward.permit()
                if isinstance(channels, ParallelExec) and answer == b"\x01":
                    channels.agent_permits.add(event.value)
                    print("Agent request", C.string_at(event.data, event.length).decode("ascii"), flush=True)
            elif kind == 29 and forward is not None and forward.agent:
                forward.start(C.string_at(event.data, event.length))
            else:
                raise RuntimeError(f"Unexpected server event {kind}")
            if lib.libsshHS_server_reply(ctx, answer, len(answer)):
                raise RuntimeError("Could not acknowledge server event")


def serve(listener, handler, completed_connections=1, shutdown=None):
    # Bound live contexts and accepted sockets, including while shutting down.
    listener.settimeout(0.1)
    pending = {}
    with ThreadPoolExecutor(max_workers=4) as workers:
        try:
            while True:
                for future, peer in list(pending.items()):
                    if future.done():
                        del pending[future]
                        peer.close()
                        try:
                            code = future.result()
                        except OSError as exc:
                            print(f"Connection ended ({exc}).", file=sys.stderr, flush=True)
                            continue
                        if code == 0:
                            print("Authenticated exec test completed.", flush=True)
                            completed_connections -= 1
                            if completed_connections == 0:
                                return 0
                        else:
                            print(f"Session ended ({code}). Waiting for another client.", file=sys.stderr, flush=True)
                if len(pending) >= 4:
                    wait(pending, return_when=FIRST_COMPLETED)
                    continue
                try:
                    peer, _ = listener.accept()
                except TimeoutError:
                    continue
                except OSError as exc:
                    if exc.errno in (errno.EINTR, errno.ECONNABORTED, errno.ECONNRESET):
                        continue
                    raise
                pending[workers.submit(handler, peer)] = peer
        finally:
            if shutdown is not None:
                shutdown.set()
                if pending:
                    wait(pending, timeout=3)
            for peer in pending.values():
                try:
                    peer.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                peer.close()


def main():
    parser = argparse.ArgumentParser(
        description="Run one successful SSH public-key exec test in the foreground."
    )
    login = parser.add_mutually_exclusive_group(required=True)
    login.add_argument(
        "--public-key",
        type=Path,
        help="one OpenSSH-format Ed25519 public key",
    )
    login.add_argument("--user-ca", type=Path,
                       help="trust this OpenSSH Ed25519 CA for user certificates with principal hotstone")
    login.add_argument("--security-key", type=Path, help="authorize one OpenSSH Ed25519-SK public key")
    parser.add_argument("--revoke-key-certificate", type=Path, action="append", default=[],
                        help="revoke the subject key of a user certificate issued by --user-ca")
    parser.add_argument("--revoke-serial-certificate", type=Path, action="append", default=[],
                        help="revoke the CA and serial of a user certificate issued by --user-ca")
    parser.add_argument("--require-uv", action="store_true", help="require signed FIDO user verification as well as presence")
    parser.add_argument("--sk-counter-db", type=Path, help="store per-credential signature counters across restarts in this SQLite file")
    parser.add_argument("--revoke-certificate", type=Path, action="append", default=[], metavar="CERT.pub",
                        help="reject this exact public user certificate (requires --user-ca, repeatable)")
    parser.add_argument("--account-permit-port-forwarding", action="store_true",
                        help="include TCP forwarding in the account policy; the exec-only test server has no TCP relay")
    parser.add_argument(
        "--host-key",
        type=Path,
        help="reuse an existing OpenSSH Ed25519 private host key",
    )
    parser.add_argument("--ask-passphrase", action="store_true",
                        help="read the host key passphrase from the terminal or one line of redirected stdin")
    parser.add_argument(
        "--library",
        type=Path,
        help="path to the HotStone server DLL or shared library",
    )
    parser.add_argument(
        "--listen",
        default="127.0.0.1",
        type=ipaddress.ip_address,
        help="numeric address to bind (default 127.0.0.1)",
    )
    parser.add_argument(
        "--port", default=2222, type=int, help="TCP port (default 2222)"
    )
    parser.add_argument("--parallel-exec", action="store_true",
                        help="serve hotstone-test and hotstone-stream as independent exec channels")
    parser.add_argument("--interactive", action="store_true",
                        help="serve the built-in terminal (help, size, exit), hotstone-test and the hotstone-echo subsystem")
    parser.add_argument("--session-account", nargs=3, action="append", default=[], metavar=("NAME", "PUBLIC_KEY", "PROFILE"),
                        help="additional interactive SSH account with its own Ed25519 key and terminal or echo services")
    parser.add_argument("--completed-connections", type=int, default=1, metavar="N",
                        help="finish after N successful SSH connections and close remaining workers (default 1)")
    parser.add_argument("--account-permit-pty", action="store_true",
                        help="allow PTY requests for a user certificate containing permit-pty")
    parser.add_argument("--sftp-root", type=Path, help="serve SFTP v3 within this directory for the configured key")
    parser.add_argument("--sftp-read-only", action="store_true", help="limit the primary SFTP account to reads")
    parser.add_argument("--sftp-account", nargs=4, action="append", default=[], metavar=("NAME", "PUBLIC_KEY", "ROOT", "ACCESS"),
                        help="additional SFTP account with its own Ed25519 key, root directory and ro or rw access")
    parser.add_argument("--remote-forward", action="store_true", help="permit one remote TCP listener for this account")
    selected = parser.add_mutually_exclusive_group()
    selected.add_argument("--direct-tcp", nargs=2, metavar=("ADDRESS", "PORT"), help="allow one exact loopback TCP destination")
    selected.add_argument("--listen-tcp", nargs=2, metavar=("ADDRESS", "PORT"), help="allow one exact loopback TCP bind, 0 for allocation")
    selected.add_argument("--direct-unix", type=Path, help="allow one socket in a private Unix directory")
    selected.add_argument("--listen-unix", type=Path, help="allow one listener in a private Unix directory")
    parser.add_argument("--agent-forward", action="store_true", help="Unix: explicitly allow hotstone-agent-count to use "
                        "the client agent; the remote account can request signatures during the connection")
    parser.add_argument("--forward-bind-address", type=ipaddress.ip_address,
                        help="also permit this explicit numeric listen address for remote forwarding")
    parser.add_argument("--worker-user", help="Linux: keep the host key in a signing monitor and run SSH under this account")
    parser.add_argument("--windows-host-signer", help="Windows: use this separately started local signing pipe")
    parser.add_argument("--signer-public", type=Path, help="pinned public Ed25519 key of the Windows signer")
    parser.add_argument("--signer-fd", type=int, help=argparse.SUPPRESS)
    parser.add_argument("--signer-parent", type=int, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.completed_connections < 1:
        parser.error("--completed-connections must be positive")
    if args.session_account and not (args.interactive and args.public_key):
        parser.error("--session-account requires --interactive and --public-key")
    if args.sftp_account and not (args.sftp_root and args.public_key):
        parser.error("--sftp-account requires --sftp-root and --public-key")
    if args.sftp_read_only and not args.sftp_root:
        parser.error("--sftp-read-only requires --sftp-root")
    windows_identity = args.windows_host_signer is not None or args.signer_public is not None
    if windows_identity and (os.name != "nt" or not args.windows_host_signer or args.signer_public is None
                             or args.host_key or args.ask_passphrase or args.worker_user
                             or args.signer_fd is not None or args.signer_parent is not None):
        parser.error("Use --windows-host-signer with --signer-public as the only host identity")
    endpoint = None
    if args.direct_tcp or args.listen_tcp:
        name, text = args.direct_tcp or args.listen_tcp
        try:
            address, port = ipaddress.ip_address(name), int(text)
            if not address.is_loopback or not (int(bool(args.direct_tcp)) <= port <= 65535):
                raise ValueError
        except ValueError:
            parser.error("Select a numeric loopback address and a valid TCP port")
        endpoint = (1 if args.direct_tcp else 2, str(address).encode(), port)
    if args.direct_unix or args.listen_unix:
        path = args.direct_unix or args.listen_unix
        if os.name != "posix" or not path.is_absolute():
            parser.error("The private Unix endpoint requires an absolute path on Unix")
        endpoint = (3 if args.direct_unix else 4, os.fsencode(path), 0)
    if sum(map(bool, (args.sftp_root, args.parallel_exec or args.agent_forward, args.remote_forward, args.interactive, endpoint))) > 1:
        parser.error("Choose one channel profile")
    if args.agent_forward and (os.name != "posix" or args.user_ca):
        parser.error("--agent-forward requires a Unix private socket and a pinned account key")
    if args.forward_bind_address is not None and not args.remote_forward:
        parser.error("--forward-bind-address requires --remote-forward")
    if (args.require_uv or args.sk_counter_db) and not args.security_key:
        parser.error("--require-uv and --sk-counter-db apply only with --security-key")
    if (args.revoke_certificate or args.revoke_key_certificate or args.revoke_serial_certificate) and not args.user_ca:
        parser.error("--revoke-certificate requires --user-ca")
    if args.account_permit_port_forwarding and not args.user_ca:
        parser.error("--account-permit-port-forwarding requires --user-ca")
    if args.account_permit_pty and not (args.user_ca and args.interactive):
        parser.error("--account-permit-pty requires --user-ca and --interactive")
    if args.ask_passphrase and args.host_key is None:
        parser.error("--ask-passphrase requires --host-key")
    if not 1024 <= args.port <= 65535:
        parser.error("Choose a port between 1024 and 65535")
    if args.worker_user or args.signer_fd is not None or args.signer_parent is not None:
        if not sys.platform.startswith("linux"):
            parser.error("The uid-separated signing monitor requires Linux")
        if args.worker_user:
            if args.signer_fd is not None or args.signer_parent is not None:
                parser.error("Conflicting signer configuration")
            return signing_monitor(args)
        if args.signer_fd is None or args.signer_parent is None or args.host_key:
            parser.error("Incomplete signer connection")
        bind_signer_parent(args.signer_parent)
    require_unprivileged_listener()
    with (args.public_key or args.user_ca or args.security_key).open("rb") as public:
        data = public.read(8193)
    if len(data) > 8192 or len(data.strip().splitlines()) != 1:
        if args.user_ca:
            parser.error("Expected one line containing the public OpenSSH Ed25519 CA key")
        parser.error("Expected one line from PuTTYgen's OpenSSH public-key field")
    if args.security_key:
        key, application = read_security_key(data)
    else:
        key = serialization.load_ssh_public_key(data.strip())
    if not isinstance(key, Ed25519PublicKey):
        parser.error("An Ed25519 public key is required")
    lib = load_api(args.library)
    accounts = {}
    if args.session_account or args.sftp_account:
        lib.libsshHS_server_add_session_account.argtypes = [C.c_void_p, C.c_char_p, C.POINTER(C.c_ubyte)]
        extra = args.session_account or [(name, keyfile, access) for name, keyfile, _, access in args.sftp_account]
        profiles = ("ro", "rw") if args.sftp_account else ("terminal", "echo")
        for name, keyfile, profile in extra:
            account = name.encode("utf-8")
            if not 1 <= len(account) <= 255 or account in accounts or account == USER or profile not in profiles:
                parser.error(f"Use a distinct account name and one of {profiles}")
            with Path(keyfile).open("rb") as public:
                data = public.read(8193)
            if len(data) > 8192 or len(data.strip().splitlines()) != 1:
                parser.error("Expected one public Ed25519 key per account")
            public_key = serialization.load_ssh_public_key(data.strip())
            if not isinstance(public_key, Ed25519PublicKey):
                parser.error("Expected an Ed25519 account key")
            accounts[account] = (raw(public_key), profile)
    if args.interactive:
        lib.libsshHS_server_set_session_handler.argtypes = [C.c_void_p, C.c_uint32]
    if args.sftp_root:
        lib.libsshHS_server_set_sftp.argtypes = [C.c_void_p]
    if args.remote_forward:
        lib.libsshHS_server_set_remote_forward.argtypes = [C.c_void_p, C.c_char_p, C.c_size_t]
    if args.agent_forward:
        lib.libsshHS_server_set_agent_forward.argtypes = [C.c_void_p]
    if args.parallel_exec or endpoint:
        if not hasattr(lib, "libsshHS_server_set_exec_channels"):
            parser.error("--parallel-exec requires the P53 server library")
        lib.libsshHS_server_set_exec_channels.argtypes = [C.c_void_p, C.POINTER(C.c_char_p), C.c_size_t, C.c_uint32]
        lib.libsshHS_server_request_rekey.argtypes = [C.c_void_p]
        lib.libsshHS_server_transport_info_v2.argtypes = [C.c_void_p, C.POINTER(Transport)]
    if args.security_key:
        if not hasattr(lib, "libsshHS_server_set_security_key"):
            parser.error("--security-key requires the P52 server library")
        setter = lib.libsshHS_server_set_security_key
        setter.argtypes = [C.c_void_p, C.c_char_p, C.c_size_t, C.c_uint32]
        setter.restype = C.c_int32
    revoked = None
    if args.revoke_certificate or args.revoke_key_certificate or args.revoke_serial_certificate:
        if not hasattr(lib, "libsshHS_server_set_revoked_certificates"):
            parser.error("--revoke-certificate requires libsshHS 0.7.0 or later")
        if not hasattr(serialization, "load_ssh_public_identity"):
            parser.error("--revoke-certificate requires python cryptography 40 or later")
        if args.revoke_key_certificate or args.revoke_serial_certificate:
            if not hasattr(lib, "libsshHS_server_set_revocation_selectors"):
                parser.error("Key and serial revocation require libsshHS 0.10.0-rc.3 or later")
            setter = lib.libsshHS_server_set_revocation_selectors
        else:
            setter = lib.libsshHS_server_set_revoked_certificates
        lib.revocation_setter = setter
        setter.argtypes = [C.c_void_p, C.POINTER(KEY), C.c_size_t]
        setter.restype = C.c_int32
        revoked = revoked_user_certificates(
            [("certificate", p) for p in (args.revoke_certificate or [])]
            + [("key", p) for p in args.revoke_key_certificate]
            + [("serial", p) for p in args.revoke_serial_certificate], key)
    if args.user_ca:
        if not hasattr(lib, "libsshHS_server_start_user_certificate"):
            parser.error("--user-ca requires libsshHS 0.6.0 or later")
        start = lib.libsshHS_server_start_user_certificate
        start.argtypes = [C.c_void_p, C.POINTER(Config), C.POINTER(C.c_ubyte)]
        start.restype = C.c_int32
        if hasattr(lib, "libsshHS_server_start_user_certificate_with_policy"):
            policy_start = lib.libsshHS_server_start_user_certificate_with_policy
            policy_start.argtypes = [*start.argtypes, C.c_uint32]
            policy_start.restype = C.c_int32
        elif args.account_permit_port_forwarding:
            parser.error("--account-permit-port-forwarding requires libsshHS 0.8.0 or later")
    family = socket.AF_INET if args.listen.version == 4 else socket.AF_INET6
    with ExitStack() as stack:
        roots = {}
        module_dir = (Path("/usr/lib/hotstone-testserver") if Path(__file__).absolute() == Path("/usr/bin/hotstone-testserver")
                      else Path(__file__).parent)
        if args.sftp_root:
            module = runpy.run_path(str(module_dir / "sftp_root.py"))
            roots[USER] = stack.enter_context(closing(module["Root"](args.sftp_root))), args.sftp_read_only
            for name, _, directory, access in args.sftp_account:
                roots[name.encode()] = stack.enter_context(closing(module["Root"](Path(directory)))), access == "ro"
        forward_address = None
        if args.remote_forward or args.agent_forward or endpoint:
            endpoints = runpy.run_path(str(module_dir / "forward_endpoints.py"))
        if endpoint:
            lib.libsshHS_server_set_forward_endpoint.argtypes = [C.c_void_p, C.c_uint32, C.c_char_p, C.c_size_t, C.c_uint32]
        if args.remote_forward:
            forward_address = str(args.forward_bind_address).encode() if args.forward_bind_address is not None else b""
        sk_policy = None
        if args.security_key:
            db = stack.enter_context(closing(sqlite3.connect(args.sk_counter_db or ":memory:", timeout=2, check_same_thread=False)))
            sk_policy = SecurityKeyPolicy(db, key, application, args.require_uv)
        if args.windows_host_signer:
            signer = runpy.run_path(str(module_dir / "host_signer_windows.py"))
            identity = signer["identity"](args.windows_host_signer, args.signer_public)
        elif args.signer_fd is not None:
            identity = worker_identity(args.signer_fd)
        else:
            identity = host_identity(lib, args.host_key, args.ask_passphrase)
        host, sign = stack.enter_context(identity)
        setup = (lib, host, key, args.user_ca is not None, revoked,
                 int(args.account_permit_port_forwarding) | (2 if args.account_permit_pty else 0),
                 sk_policy, args.parallel_exec, bool(roots), forward_address, args.agent_forward, args.interactive, accounts, endpoint)
        with session_context(*setup):
            pass  # Validate the configured trust anchors before opening the listener.
        listener = stack.enter_context(socket.socket(family, socket.SOCK_STREAM))
        option = socket.SO_EXCLUSIVEADDRUSE if os.name == "nt" else socket.SO_REUSEADDR
        listener.setsockopt(socket.SOL_SOCKET, option, 1)
        listener.bind((str(args.listen), args.port))
        listener.listen(4)
        print(f"Host key {fingerprint(host)}", flush=True)
        print(
            f"Listening on {args.listen} port {args.port}, user hotstone, command hotstone-test",
            flush=True,
        )
        shutdown = threading.Event() if args.interactive else None
        def handle(peer):
            if args.interactive or args.sftp_root:
                peer.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            with ExitStack() as channel:
                files = None
                if roots:
                    files = channel.enter_context(closing(module["AccountFiles"](roots, None if accounts else USER)))
                forward = channel.enter_context(closing(endpoints["RemoteSockets"]())) if args.remote_forward else None
                if endpoint:
                    forward = channel.enter_context(closing(endpoints["SelectedEndpoint"](*endpoint)))
                if args.agent_forward:
                    forward = channel.enter_context(closing(endpoints["AgentSocket"]()))
                return session(lib, peer, sign, setup, args.user_ca is not None, sk_policy, files, forward, shutdown)
        return serve(listener, handle, args.completed_connections, shutdown)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except (OSError, TypeError, ValueError, RuntimeError, sqlite3.Error) as exc:
        msg = (
            "Address or port already in use"
            if getattr(exc, "errno", None) == errno.EADDRINUSE
            else str(exc)
        )
        sys.exit(msg)
