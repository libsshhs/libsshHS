"""Handle one systemd-accepted SSH connection as the owning Linux user."""
import argparse
import os
import pwd
import select
import socket
import stat
import struct
import sys
import sysconfig
import time
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))  # Also works under python -I in the packaged unit.
from channel import Channel, resize, wait_channels

if not (HERE / "login_keys.py").exists():
    sys.path.insert(0, str(HERE.parents[1] / "client/login"))
from login_keys import fingerprint

if not (HERE / "libsshhs.py").exists():
    sys.path.insert(0, str(HERE.parents[1] / "bindings/python"))
from libsshhs import Library, SSHError

WINDOW = 65536


def account_details():
    uid = os.getuid()
    if not uid or set(os.getresuid()) != {uid} or len(set(os.getresgid())) != 1:
        raise PermissionError("Use the ordinary Linux account that will own the sessions")
    for line in Path("/proc/self/status").read_text().splitlines():
        if line.startswith(("CapEff:", "CapPrm:", "CapAmb:")) and int(line.split()[1], 16):
            raise PermissionError("The login worker must run without process capabilities")
    account = pwd.getpwuid(uid)
    if (not os.path.isabs(account.pw_shell) or Path(account.pw_shell).name in ("false", "nologin")
            or not os.access(account.pw_shell, os.X_OK)):
        raise PermissionError("This account has no usable login shell")
    if Path("/etc/nologin").exists() or Path("/run/nologin").exists():
        raise PermissionError("The system is currently closed for logins")
    return account


def check_directory(directory):
    for parent in (directory, *directory.parents):
        info = parent.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, os.getuid())
                or info.st_mode & 0o022):
            raise PermissionError(f"Untrusted login configuration directory: {parent}")


def configuration(directory, authorized_key=None, *, enrollment=False):
    check_directory(directory)
    path = authorized_key or directory / "authorized_key.pub"
    check_directory(path.parent)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
            raise PermissionError("The authorized public key must belong to this user and be write-protected")
        key_text = stream.read(16385)
    if len(key_text) > 16384 or len(key_text.strip().splitlines()) != 1:
        raise ValueError("Expected one authorized Ed25519 public key")
    if enrollment:
        from login_keys import login_public
        return login_public(key_text)
    if not key_text.strip().startswith(b"ssh-ed25519 "):
        raise ValueError("The legacy transport only accepts ssh-ed25519.")
    key = serialization.load_ssh_public_key(key_text.strip())
    if not isinstance(key, Ed25519PublicKey):
        raise TypeError("An Ed25519 public key is required")
    return key


def private_file(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise PermissionError("The host key must be a regular file private to the service account (mode 0600)")
        data = stream.read(16385)
    if len(data) > 16384:
        raise ValueError("Host key exceeds 16 KiB")
    return data


def environment(conn, account):
    peer, local = conn.getpeername(), conn.getsockname()
    env = {"HOME": account.pw_dir, "USER": account.pw_name, "LOGNAME": account.pw_name,
           "SHELL": account.pw_shell, "PATH": "/usr/local/bin:/usr/bin:/bin:/usr/local/sbin:/usr/sbin:/sbin",
           "LANG": "C.UTF-8", "SSH_CONNECTION": f"{peer[0]} {peer[1]} {local[0]} {local[1]}",
           "SSH_CLIENT": f"{peer[0]} {peer[1]} {local[1]}"}
    runtime = Path("/run/user") / str(account.pw_uid)
    if runtime.is_dir() and runtime.stat().st_uid == account.pw_uid:
        env["XDG_RUNTIME_DIR"] = str(runtime)
        if (runtime / "bus").exists():
            env["DBUS_SESSION_BUS_ADDRESS"] = "unix:path=" + str(runtime / "bus")
    return env


def login_banner(host_key, user, path=None):
    def display(value):
        return "".join(ch if ch.isprintable() else "\ufffd" for ch in value)

    from setup_config import banner_template
    template = banner_template(path or HERE / "login_banner.txt")
    text = template.format(hostname=display(socket.gethostname()), user=display(user),
                           fingerprint=fingerprint(Ed25519PublicKey.from_public_bytes(host_key)))
    # Channel data bypasses the PTY line discipline.
    return text.replace("\n", "\r\n").encode("utf-8")


def channel_event(channels, kind, ident, data, account, env, host_key, settings=None, factory=Channel):
    if len(data) > WINDOW or not 0 <= ident <= 0xffffffff:
        raise ValueError("Invalid SSH channel event size")
    if kind == 17:
        if ident in channels:
            channels.pop(ident).close()
        return b""
    ch = channels.get(ident)
    if ch is None:
        if kind not in (31, 33):
            raise RuntimeError("Unknown SSH session channel")
        if len(channels) >= (settings.max_channels if settings else 16):
            return b"\x00"
        ch = channels[ident] = factory()
    if kind == 31:
        try:
            ch.pty(data)
            return b"\x01"
        except (ValueError, OSError, UnicodeError, struct.error):
            return b"\x00"
    if kind == 32:
        if ch.master is not None:
            try:
                resize(ch.master, data)
            except (ValueError, OSError, struct.error):
                return b""
    elif kind == 33:
        if not data or data[0] not in (1, 2, 3):
            return b"\x00"
        if settings and not settings.sftp and data == b"\x03sftp":
            return b"\x00"
        child_env = env.copy()
        if ch.master is not None:
            child_env["SSH_TTY"] = os.ttyname(ch.slave)
            # Like OpenSSH, an empty client TERM leaves TERM unset.
            if ch.term:
                child_env["TERM"] = ch.term
            else:
                child_env.pop("TERM", None)
        try:
            banner = b""
            if ch.master is not None and data[0] == 1 and (settings is None or settings.banner):
                banner = login_banner(host_key, account.pw_name, settings.banner if settings else None)
            return bytes([ch.start(data[0], data[1:], account, child_env, banner)])
        except (OSError, ValueError) as error:
            print(f"Session start failed: {error}", file=sys.stderr)
            return b"\x00"
    elif kind == 34:
        if len(ch.buffer) + len(data) > WINDOW:
            raise RuntimeError("Input exceeds the SSH receive window")
        ch.buffer.extend(data)
        used = ch.flush()
        return struct.pack(">I", used) if used else b""
    elif kind == 35:
        ch.eof = True
        if not ch.buffer:
            ch.flush()
    elif kind == 14:
        if len(data) != 4:
            return b"\x04"
        return ch.produce(int.from_bytes(data, "big"))
    else:
        raise RuntimeError(f"Unexpected SSH channel event {kind}")
    return b""


def serve(conn, account, directory, library, forward=None, settings=None):
    # This legacy in-process harness is retained only for an unprivileged,
    # local installer self-test. Production connections must use login_server.
    import ipaddress
    if os.getuid() == 0 or not ipaddress.ip_address(conn.getpeername()[0]).is_loopback:
        raise PermissionError('In-process harness requires an unprivileged loopback connection')
    if settings and settings.user != account.pw_name:
        raise PermissionError("Service account does not match the active configuration")
    login_key = configuration(directory, settings.authorized_key if settings else None).public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    system_lib = Path("/usr/lib") / sysconfig.get_config_var("MULTIARCH") / "libsshhs_server.so.1"
    native = Library("server", library or system_lib)
    env = environment(conn, account)
    conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    conn.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    deadline = time.monotonic() + 30
    channels = {}
    endpoint = None
    if forward:
        if not (HERE / "forward_endpoints.py").exists():
            sys.path.insert(0, str(HERE.parent / "examples"))
        from forward_endpoints import SelectedEndpoint
        endpoint = SelectedEndpoint(*forward)

    def check_deadline():
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("SSH authentication timed out")
            conn.settimeout(remaining)

    def read(size):
        check_deadline()
        return conn.recv(size)

    def write(block):
        check_deadline()
        conn.sendall(block)

    def event(kind, ident, data):
        nonlocal deadline
        if kind == 8:
            return bytes([1]) if select.select([conn], [], [], 0)[0] else b""
        if kind in (18, 49, 51):
            if deadline is not None:
                # Both the session and endpoint events follow native user authentication.
                deadline = None
                conn.settimeout(None)
                print(f"Authenticated {account.pw_name} from {conn.getpeername()[0]}", file=sys.stderr)
        if endpoint is not None:
            return endpoint.event(kind, ident, data, conn, False, 15 if kind == 49 else None)
        if kind == 18:
            return wait_channels(conn, channels, bool(ident))
        return channel_event(channels, kind, ident, data, account, env, host, settings)

    try:
        with native.signer(private_file(directory / "host_ed25519")) as (host, sign):
            native.run(account.pw_name, host, login_key, read, write, sign, event, window=WINDOW, forward=forward)
    except EOFError:
        pass
    except SSHError as error:
        if error.code != -9:
            raise
    finally:
        if endpoint is not None:
            endpoint.close()
        for ch in channels.values():
            ch.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config-dir", type=Path)
    parser.add_argument("--library", type=Path)
    parser.add_argument("--settings", type=Path)
    parser.add_argument("--forward", nargs=3, metavar=("DIRECTION", "ADDRESS", "PORT"))
    parser.add_argument("--self-test", action="store_true", help="unprivileged loopback test harness only")
    args = parser.parse_args()
    if not args.self_test:
        parser.error('This legacy worker is retired. Use hotstone-login-setup and hotstone-login.service.')
    account = account_details()
    directory = args.config_dir or Path(account.pw_dir) / ".config" / "hotstone-login"
    os.umask(0o077)
    # Never leave a second copy of the network socket on an inherited standard fd.
    with socket.socket(fileno=os.dup(0)) as conn:
        null = os.open(os.devnull, os.O_RDWR)
        try:
            os.dup2(null, 0)
            os.dup2(null, 1)
        finally:
            os.close(null)
        from listener_config import forwarding_endpoint
        rule = forwarding_endpoint(*args.forward) if args.forward else None
        from setup_config import Settings
        serve(conn, account, directory.absolute(), args.library, rule, Settings.load(args.settings) if args.settings else None)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, TypeError, RuntimeError) as error:
        sys.exit(str(error))
