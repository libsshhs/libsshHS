"""Reusable Python binding for the public libsshHS ABI 1 session and SFTP APIs.

The embedding application owns the transport, authentication deadline, signer
and service callbacks. A Library can drive independent concurrent connections.
Each run owns a fresh native context, freed even when a callback raises.
"""
import ctypes as C
from contextlib import contextmanager
from pathlib import Path

KEY = C.c_ubyte * 32


class Config(C.Structure):
    _fields_ = [("size", C.c_size_t), ("user", C.c_char_p), ("command", C.c_char_p),
                ("host_key", KEY), ("user_key", KEY), ("host_known", C.c_uint32)]


class Policy(C.Structure):
    _fields_ = [("size", C.c_size_t), ("kex_mask", C.c_uint32), ("cipher_mask", C.c_uint32),
                ("flags", C.c_uint32), ("auth_attempts", C.c_uint32), ("rekey_bytes", C.c_uint64)]


class Event(C.Structure):
    _fields_ = [("data", C.c_void_p), ("length", C.c_size_t), ("value", C.c_uint32)]


class Request(C.Structure):
    _fields_ = [("size", C.c_size_t), ("service", C.c_uint32), ("argument", C.c_char_p),
                ("terminal", C.c_char_p), ("columns", C.c_uint32), ("rows", C.c_uint32),
                ("pixel_width", C.c_uint32), ("pixel_height", C.c_uint32),
                ("modes", C.c_char_p), ("modes_length", C.c_size_t)]


class SSHError(RuntimeError):
    def __init__(self, code, operation):
        meanings = {-5: "unknown host", -6: "server host key differs from the saved pin",
                    -7: "authentication refused for this account and identity", -8: "service unavailable",
                    -9: "peer closed the transport", -10: "operation timed out", -13: "could not unlock key"}
        self.code = code
        super().__init__(f"{operation}: {meanings.get(code, 'libsshHS error')} ({code})")


def checked(rc, operation):
    if rc:
        raise SSHError(rc, operation)


class Library:
    def __init__(self, role, path):
        if role not in ("client", "server"):
            raise ValueError("Choose the client or server library")
        self.role = role
        self.dll = C.CDLL(str(Path(path).resolve(strict=True)))
        ptr = C.c_void_p
        def bind(name, result, *args):
            fn = getattr(self.dll, f"libsshHS_{role}_{name}")
            fn.restype, fn.argtypes = result, list(args)
            setattr(self, name, fn)
        bind("abi_version", C.c_uint32)
        if self.abi_version() != 1:
            raise ValueError("libsshHS ABI 1 required")
        bind("new", ptr)
        bind("free", None, ptr)
        bind("configure", C.c_int32, ptr, C.POINTER(Policy))
        bind("start", C.c_int32, ptr, C.POINTER(Config))
        bind("next", C.c_int32, ptr, C.POINTER(Event))
        bind("reply", C.c_int32, ptr, C.c_char_p, C.c_size_t)
        bind("set_sftp", C.c_int32, ptr)
        bind("key_import", C.c_int32, C.c_char_p, C.c_size_t, C.c_char_p, C.c_size_t, C.c_uint32,
             C.POINTER(ptr), C.POINTER(C.c_ubyte))
        bind("key_sign", C.c_int32, ptr, C.c_char_p, C.c_size_t, C.POINTER(C.c_ubyte))
        bind("key_free", None, ptr)
        if role == "server":
            bind("set_session_handler", C.c_int32, ptr, C.c_uint32)
            bind("set_forward_endpoint", C.c_int32, ptr, C.c_uint32, C.c_char_p, C.c_size_t, C.c_uint32)
        else:
            bind("add_session", C.c_int32, ptr, C.POINTER(Request), C.c_uint32)
            try:
                bind("set_security_key", C.c_int32, ptr, C.c_char_p, C.c_size_t, C.c_uint32)
            except AttributeError:
                self.set_security_key = None
            try:
                bind("auth_banner", ptr, ptr, C.POINTER(C.c_size_t))
            except AttributeError:  # Released before the banner accessor; banners stay hidden.
                self.auth_banner = None

    @contextmanager
    def signer(self, private_file, passphrase=b""):
        """Yield (32-byte public key, sign callback) for an OpenSSH Ed25519 key."""
        handle, public = C.c_void_p(), KEY()
        checked(self.key_import(private_file, len(private_file), passphrase, len(passphrase), 0,
                                C.byref(handle), public), "key import")
        try:
            def sign(message):
                if not handle.value:
                    raise ValueError("The signing key has been closed")
                signature = (C.c_ubyte * 64)()
                checked(self.key_sign(handle, message, len(message), signature), "sign")
                return bytes(signature)
            yield bytes(public), sign
        finally:
            self.key_free(handle)
            handle.value = None

    def run(self, user, host_public, user_public, read, write, sign, event_handler, *,
            requests=(), sftp=False, window=65536, policy=None, forward=None, banner=None,
            security_key_application=None):
        """Drive one accepted or connected transport. write delivers the full block.

        For client session channels supply Request objects. For a server, accept
        services in event_handler. With sftp=True, dispatch native SFTP events.
        event_handler receives (event number, channel or value, bytes) and returns
        the ABI reply bytes. A new run can use the same Library and another socket.
        A client may pass banner, which receives each newly arrived part of the
        server's RFC 4252 authentication banner as raw bytes, also before a refusal
        is raised. Filter control characters before displaying them.
        For an Ed25519-SK client, pass the application as bytes. The sign
        callback must return an SSH SK signature blob. The native client
        requires both presence and user verification for this mode.
        """
        if len(host_public) != 32 or len(user_public) != 32 or not user or "\0" in user:
            raise ValueError("A username and two 32-byte Ed25519 public keys are required")
        if (self.role == "server" or sftp) and requests:
            raise ValueError("Session requests belong to a client in session mode")
        if forward is not None and (self.role != "server" or sftp):
            raise ValueError("Supply a forwarding endpoint for a dedicated server transport")
        if banner is not None and self.role != "client":
            raise ValueError("Only a client receives authentication banners")
        sk = security_key_application
        if sk is not None:
            if self.role != "client" or self.set_security_key is None:
                raise ValueError("An SK-capable libsshHS client is required")
            if not isinstance(sk, bytes) or not sk or b"\0" in sk:
                raise ValueError("Invalid security key application")
        ctx = self.new()
        if not ctx:
            raise MemoryError("Could not allocate SSH context")
        try:
            if forward is not None:
                kind, address, port = forward
                checked(self.set_forward_endpoint(ctx, kind, address, len(address), port), "forwarding setup")
            elif sftp:
                checked(self.set_sftp(ctx), "SFTP setup")
            elif self.role == "server":
                checked(self.set_session_handler(ctx, window), "session handler setup")
            else:
                if not requests:
                    raise ValueError("Supply at least one client session request")
                for request in requests:
                    request.size = C.sizeof(Request)
                    checked(self.add_session(ctx, C.byref(request), window), "session request")
            policy = policy or Policy()
            policy.size = C.sizeof(Policy)
            checked(self.configure(ctx, C.byref(policy)), "configure")
            if sk is not None:
                checked(self.set_security_key(ctx, sk, len(sk), 1), "require verified security key")
            service = b"forward" if forward is not None else (b"sftp" if sftp else None)
            cfg = Config(C.sizeof(Config), user.encode(), service,
                         KEY.from_buffer_copy(host_public), KEY.from_buffer_copy(user_public), 1)
            checked(self.start(ctx, C.byref(cfg)), "start")
            event = Event()
            shown = 0
            while True:
                kind = self.next(ctx, C.byref(event))
                if banner is not None and self.auth_banner is not None:
                    length = C.c_size_t()
                    data = self.auth_banner(ctx, C.byref(length))
                    if data and length.value > shown:
                        part = C.string_at(data + shown, length.value - shown)
                        shown = length.value
                        banner(part)
                if kind == 0:
                    return event.value
                if kind < 0:
                    raise SSHError(kind, "SSH session")
                answer = b""
                if kind == 1:
                    answer = read(min(event.length, 65536))
                    if not answer:
                        raise EOFError("SSH peer closed the connection")
                elif kind == 2:
                    write(C.string_at(event.data, event.length))
                elif kind in (3, 11):
                    if kind != (11 if sk is not None else 3):
                        raise ValueError("Unexpected signing method")
                    answer = sign(C.string_at(event.data, event.length))
                elif kind != 4:  # TRUST follows cryptographic verification of the configured pin.
                    answer = event_handler(kind, event.value, C.string_at(event.data, event.length))
                checked(self.reply(ctx, answer, len(answer)), f"reply to event {kind}")
        finally:
            self.free(ctx)
