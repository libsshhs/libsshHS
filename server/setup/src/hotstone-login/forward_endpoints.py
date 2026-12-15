"""Per-connection endpoints for the opt-in forwarding profile."""

import errno
import ipaddress
import os
import select
import socket
import stat
import struct
import sys
import tempfile
import threading
from contextlib import ExitStack


class RemoteSockets:
    agent = False

    def __init__(self):
        self.listeners = []
        self.peer = None
        self.completed = False
        self.prefer_peer = False

    def cancel(self):
        for item in self.listeners:
            item.close()
        self.listeners.clear()

    def drop_peer(self):
        if self.peer is not None:
            self.peer.close()
            self.peer = None

    def close(self):
        self.drop_peer()
        self.cancel()

    def listen(self, data):
        length = int.from_bytes(data[:4], "big")
        requested = data[4:4 + length].decode("ascii")
        port = int.from_bytes(data[4 + length:], "big")
        if self.listeners or len(data) != length + 8:
            raise ValueError("Invalid listener request")
        names = ["127.0.0.1", "::1"] if requested == "localhost" else [requested]
        with ExitStack() as pending:
            bound = []
            for name in names:
                address = ipaddress.ip_address(name)
                stream = None
                try:
                    stream = pending.enter_context(socket.socket(socket.AF_INET6 if address.version == 6 else socket.AF_INET))
                    if address.version == 6:
                        stream.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                    if os.name == "nt":
                        stream.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                    stream.bind((name, port))
                    stream.listen(1)
                except OSError as exc:
                    if len(names) == 2 and exc.errno in (errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT):
                        if stream is not None:
                            stream.close()
                        continue
                    return b""
                port = stream.getsockname()[1]
                bound.append(stream)
            if not bound:
                return b""
            self.listeners = bound
            pending.pop_all()
        return struct.pack(">I", port)

    def event(self, kind, value, data, conn, buffered, timeout):
        if kind == 22:
            return self.listen(data)
        if kind == 23:
            others = self.listeners if value == 1 else [self.peer]
            ready, _, _ = select.select([conn, *others], [], [], 0 if buffered else timeout)
            transport_ready = buffered or conn in ready
            local = next((p for p in others if p in ready), None)
            if transport_ready and (local is None or not self.prefer_peer):
                self.prefer_peer = True
                return b"\x01"
            if local is None:
                raise TimeoutError("Forwarding idle deadline reached")
            self.prefer_peer = False
            if value == 1:
                self.peer, origin = local.accept()
                self.peer.settimeout(timeout)
                if self.agent or local.family == getattr(socket, "AF_UNIX", None):
                    return b"\x02"
                address = origin[0].encode("ascii")
                return b"\x02" + struct.pack(">I", len(address)) + address + struct.pack(">I", origin[1])
            cap = int.from_bytes(data, "big")
            if not 1 <= cap <= 32768:
                raise ValueError("Invalid channel capacity")
            chunk = local.recv(cap)
            return b"\x03" + chunk if chunk else b"\x04"
        if kind == 24:
            self.peer.settimeout(timeout)
            self.peer.sendall(data)
        elif kind == 25:
            self.peer.shutdown(socket.SHUT_WR)
        elif kind == 26:
            self.completed = True
            self.drop_peer()
        elif kind == 27:
            self.cancel()
        else:
            raise ValueError("Unexpected forwarding event")
        return b""


class SelectedEndpoint(RemoteSockets):
    """TCP or one private Unix socket selected by the embedding application."""

    def __init__(self, kind, name, port, local=None):
        super().__init__()
        self.kind, self.name, self.port = kind, name, port
        self.local = local or (name, port)
        self.bound = None
        self.owned_path = None

    @staticmethod
    def private_path(name):
        from pathlib import Path
        path = Path(os.fsdecode(name))
        if not hasattr(socket, "AF_UNIX") or os.name != "posix" or not path.is_absolute():
            raise OSError("Private Unix socket adapter unavailable")
        # A same-user private parent controls both lookups and cleanup. Reject
        # link components and directories writable by any other account.
        if path.parent.resolve(strict=True) != path.parent:
            raise PermissionError("Socket parent must be a physical directory")
        parent = path.parent.stat()
        if parent.st_uid != os.geteuid() or stat.S_IMODE(parent.st_mode) != 0o700:
            raise PermissionError("Socket parent must be owned by this user with mode 0700")
        return path

    def listen_unix(self, name):
        path = self.private_path(name)
        with ExitStack() as cleanup:
            listener = cleanup.enter_context(socket.socket(socket.AF_UNIX))
            listener.bind(str(path))
            info = path.lstat()
            self.owned_path = (path, info.st_dev, info.st_ino)
            os.chmod(path, 0o600)
            listener.listen(1)
            self.listeners.append(listener)
            cleanup.pop_all()
        return b"\x01"

    def cancel(self):
        super().cancel()
        if self.owned_path is not None:
            path, dev, ino = self.owned_path
            self.owned_path = None
            try:
                info = path.lstat()
                if stat.S_ISSOCK(info.st_mode) and (info.st_dev, info.st_ino) == (dev, ino):
                    path.unlink()
            except FileNotFoundError:
                pass

    def event(self, kind, value, data, conn, buffered, timeout):
        if kind not in (49, 50, 51):
            return super().event(kind, value, data, conn, buffered, timeout)
        width = int.from_bytes(data[:4], "big")
        name, port = data[4:4+width], data[4+width:]
        if value != self.kind or name != self.name or len(port) != (4 if value < 3 else 0):
            raise ValueError("Forwarding endpoint mismatch")
        number = int.from_bytes(port, "big")
        if self.port != number and not (self.kind == 2 and self.port == 0):
            raise ValueError("Forwarding port mismatch")
        if kind == 50:
            self.bound = name, number
            return b""
        try:
            if kind == 51:
                return self.listen(data) if value == 2 else self.listen_unix(name)
            if self.peer is not None:
                return b"\x00"
            target, port = self.local
            if value < 3:
                self.peer = socket.create_connection((target.decode("ascii"), port), timeout)
            else:
                path = self.private_path(target)
                info = path.lstat()
                if info.st_uid != os.geteuid() or not stat.S_ISSOCK(info.st_mode):
                    raise PermissionError("Expected this user's socket")
                with ExitStack() as cleanup:
                    stream = cleanup.enter_context(socket.socket(socket.AF_UNIX))
                    stream.settimeout(timeout)
                    stream.connect(str(path))
                    self.peer = stream
                    cleanup.pop_all()
        except OSError:
            return b"" if kind == 51 else b"\x00"
        return b"\x01"


class AgentSocket(RemoteSockets):
    """One private Unix endpoint and a fixed, read-only demonstration command."""
    agent = True
    command = b"hotstone-agent-count"

    def __init__(self):
        super().__init__()
        self.directory = None
        self.path = None
        self.result = None
        self.job = None
        self.consumer = None

    def permit(self):
        if os.name != "posix":
            return b"\x00"
        if self.directory is not None:
            return b"\x01"
        print("Warning: the authorized remote account can request signatures from the forwarded SSH agent "
              "for this connection.", file=sys.stderr, flush=True)
        self.directory = tempfile.TemporaryDirectory(prefix="hotstone-agent-")
        self.path = os.path.join(self.directory.name, "agent.sock")
        stream = socket.socket(socket.AF_UNIX)
        self.listeners.append(stream)
        stream.bind(self.path)
        os.chmod(self.path, 0o600)
        for path, mode in ((self.directory.name, 0o700), (self.path, 0o600)):
            info = os.lstat(path)
            if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != mode:
                raise PermissionError("Invalid owner or permissions on private agent endpoint")
        stream.listen(1)
        return b"\x01"

    def start(self, command):
        if command != self.command or self.path is None or (self.job and self.job.is_alive()):
            raise ValueError("Unexpected forwarded-agent command")
        self.result = None
        self.consumer = socket.socket(socket.AF_UNIX)
        self.consumer.settimeout(8)
        def count():
            try:
                self.consumer.connect(self.path)
                self.consumer.sendall(b"\x00\x00\x00\x01\x0b")  # REQUEST_IDENTITIES
                with self.consumer.makefile("rb") as stream:
                    header = stream.read(4)
                    size = int.from_bytes(header, "big")
                    if len(header) != 4 or not 5 <= size <= 262144:
                        raise ValueError("Invalid agent response length")
                    reply = stream.read(size)
                    if len(reply) != size or reply[0] != 12:
                        raise ValueError("Invalid agent identity response")
                    self.result = int.from_bytes(reply[1:5], "big")
            except (OSError, ValueError):
                self.result = None
            finally:
                self.consumer.close()
        self.job = threading.Thread(target=count, daemon=True)
        self.job.start()

    def close(self):
        super().close()
        if self.consumer is not None:
            try:
                self.consumer.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        if self.job is not None:
            self.job.join(9)
        if self.directory is not None:
            self.directory.cleanup()
