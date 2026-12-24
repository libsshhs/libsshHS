"""Post-authentication Linux-PAM sessions for the privileged login monitor.

This module does NOT authenticate an SSH key.  The caller must independently
verify the user's possession proof before creating its dedicated root monitor.
Only that monitor calls PamSession; never the network/pre-authentication worker.
The monitor remains privileged until close(), while its child sets groups/UID
and executes the user's command.  This preserves PAM teardown, audit loginuid,
resource limits and the session scope created by pam_systemd.

Linux-PAM is used directly, with no passwords, PAM-authenticate call or prompts.
The service name is fixed, and account expiration/password-renewal requirements
fail closed.  HOME, PATH and identity variables must still be set by the caller.
"""
import ctypes as C
from contextlib import contextmanager
import fcntl
import grp
import ipaddress
import os
from pathlib import Path
import platform
import pwd
import re
import stat
import sys
import time

# The production probe imports these policy checks from the PAM session module.
from pam_policy import (
    LoginHistorySnapshot as LoginHistorySnapshot,
    snapshot_login_history as snapshot_login_history,
    validate_pam_policy,
    verify_login_history as verify_login_history,
)


PAM_SUCCESS = 0
PAM_BUF_ERR = 5
PAM_PERM_DENIED = 6
PAM_USER_UNKNOWN = 10
PAM_NEW_AUTHTOK_REQD = 12
PAM_ACCT_EXPIRED = 13
PAM_CONV_ERR = 19
PAM_SILENT = 0x8000
PAM_USER = 2
PAM_TTY = 3
PAM_RHOST = 4
PAM_RUSER = 8
PAM_ERROR_MSG = 3
PAM_TEXT_INFO = 4
PAM_SERVICE_NAME = b"hotstone-login"

# Do not let a PAM environment replace the broker's identity, command search
# path, Python/native loader variables or SSH_CONNECTION.  These values are
# useful for a normal login and originate solely from the privileged PAM stack.
PAM_ENVIRONMENT = (
    "LANG", "LANGUAGE", "TZ", "LC_ALL", "LC_CTYPE", "LC_NUMERIC", "LC_TIME",
    "LC_COLLATE", "LC_MONETARY", "LC_MESSAGES", "LC_PAPER", "LC_NAME",
    "LC_ADDRESS", "LC_TELEPHONE", "LC_MEASUREMENT", "LC_IDENTIFICATION",
    "XDG_RUNTIME_DIR", "XDG_SESSION_ID", "XDG_SESSION_TYPE", "XDG_SESSION_CLASS",
    "XDG_SEAT", "XDG_VTNR", "DBUS_SESSION_BUS_ADDRESS",
)


class PamError(PermissionError):
    """A denied or incomplete account/session operation; never a password."""

    def __init__(self, operation, status, detail=""):
        self.operation, self.status = operation, int(status)
        detail = "".join(c for c in str(detail)[:256] if c.isprintable())
        super().__init__(f"{operation} failed (PAM {self.status})" + (f": {detail}" if detail else ""))


class PamMessage(C.Structure):
    _fields_ = [("msg_style", C.c_int), ("msg", C.c_char_p)]


class PamResponse(C.Structure):
    # Native allocation belongs to Linux-PAM after a successful conversation.
    _fields_ = [("resp", C.c_void_p), ("resp_retcode", C.c_int)]


ConversationCallback = C.CFUNCTYPE(
    C.c_int, C.c_int, C.POINTER(C.POINTER(PamMessage)),
    C.POINTER(C.POINTER(PamResponse)), C.c_void_p)


class PamConversation(C.Structure):
    _fields_ = [("conv", ConversationCallback), ("appdata_ptr", C.c_void_p)]


def _require_root():
    if set(os.getresuid()) != {0} or set(os.getresgid()) != {0}:
        raise PermissionError("PAM sessions require a separate privileged login monitor")


def _user(value):
    if (not isinstance(value, str) or len(value.encode("utf-8")) > 256
            or not re.fullmatch(r"[a-zA-Z_][a-zA-Z_0-9.-]*[$]?", value)
            or value == "root"):
        raise ValueError("An explicit non-root login account is required")
    return value.encode("utf-8")


def _remote(value):
    if not isinstance(value, str) or "%" in value:
        raise ValueError("Use a numeric remote IP address")
    return str(ipaddress.ip_address(value)).encode("ascii")


def _terminal(value):
    if value is None:
        return b"ssh"
    if not isinstance(value, str) or not re.fullmatch(r"/dev/pts/[0-9]{1,10}", value):
        raise ValueError("PAM_TTY must be the actual allocated /dev/pts device")
    return value.encode("ascii")


class LibPam:
    """Typed Linux-PAM ABI; loading it performs no account or session action."""

    def __init__(self):
        self.dll = C.CDLL("libpam.so.0", use_errno=True)
        self.libc = C.CDLL("libc.so.6", use_errno=True)
        self.libc.calloc.argtypes = [C.c_size_t, C.c_size_t]
        self.libc.calloc.restype = C.c_void_p
        self.libc.free.argtypes = [C.c_void_p]
        self.libc.free.restype = None

        def bind(name, result, *args):
            function = getattr(self.dll, "pam_" + name)
            function.restype, function.argtypes = result, list(args)
            setattr(self, name, function)

        pointer = C.c_void_p
        bind("start", C.c_int, C.c_char_p, C.c_char_p, C.POINTER(PamConversation), C.POINTER(pointer))
        bind("end", C.c_int, pointer, C.c_int)
        bind("set_item", C.c_int, pointer, C.c_int, pointer)
        bind("get_item", C.c_int, pointer, C.c_int, C.POINTER(pointer))
        bind("acct_mgmt", C.c_int, pointer, C.c_int)
        bind("open_session", C.c_int, pointer, C.c_int)
        bind("close_session", C.c_int, pointer, C.c_int)
        bind("getenv", C.c_char_p, pointer, C.c_char_p)
        bind("strerror", C.c_char_p, pointer, C.c_int)

    def conversation(self, count, messages, responses, _data):
        """Acknowledge informational messages; reject every input request.

        Never forward PAM text to the network, and never read a terminal.  The
        calloc array is required even if all responses are empty.  libpam owns
        and frees it only when this callback returns PAM_SUCCESS.
        """
        if not responses:
            return PAM_CONV_ERR
        responses[0] = C.POINTER(PamResponse)()
        if not 1 <= count <= 32 or not messages:
            return PAM_CONV_ERR
        allocation = None
        try:
            for index in range(count):
                if not messages[index] or messages[index].contents.msg_style not in (PAM_ERROR_MSG, PAM_TEXT_INFO):
                    return PAM_CONV_ERR
            allocation = self.libc.calloc(count, C.sizeof(PamResponse))
            if not allocation:
                return PAM_BUF_ERR
            responses[0] = C.cast(allocation, C.POINTER(PamResponse))
            return PAM_SUCCESS
        except Exception:
            # Exceptions must never cross a native callback boundary.
            if allocation:
                self.libc.free(allocation)
            responses[0] = C.POINTER(PamResponse)()
            return PAM_CONV_ERR


class PamSession:
    """One fixed user's PAM account check and session in a dedicated monitor.

    Usage (after verified key auth, in the privileged session-monitor child):

        with PamSession(user, rhost=peer_ip, tty=allocated_tty) as pam:
            env.update(pam.environment())
            # Fork: child sets groups/UID and execs; this monitor waits.

    close() is idempotent and always attempts every outstanding cleanup stage.
    An existing exception is preserved; cleanup errors are attached as notes.
    `_api` is an internal test seam, not a configurable runtime library path.
    """

    def __init__(self, user, *, rhost, tty=None, ruser=None, _api=None):
        self.user = _user(user)
        self.rhost, self.tty = _remote(rhost), _terminal(tty)
        self.ruser = self.user if ruser is None else _user(ruser)
        self._api = _api
        self._native_policy = _api is None
        self._handle = C.c_void_p()
        self._callback = self._conversation = None
        self._session_attempted = False
        self._opened = self._closed = False
        self._status = PAM_SUCCESS
        self.cleanup_errors = []

    def _checked(self, operation, status):
        status = int(status)
        if status != PAM_SUCCESS:
            self._status = status
            detail = self._api.strerror(self._handle, status) or b""
            raise PamError(operation, status, detail.decode("utf-8", "replace"))

    def _identity(self):
        result = C.c_void_p()
        self._checked("pam_get_item(PAM_USER)", self._api.get_item(self._handle, PAM_USER, C.byref(result)))
        if not result.value or C.string_at(result.value) != self.user:
            self._status = PAM_PERM_DENIED
            raise PamError("PAM changed the verified SSH account", PAM_PERM_DENIED)

    def _begin(self):
        _require_root()
        if self._opened or self._closed or self._handle.value:
            raise RuntimeError("A PAM transaction can only be opened once")
        try:
            uid = pwd.getpwnam(self.user.decode("utf-8")).pw_uid
        except KeyError:
            raise PamError("Unknown local login identity", PAM_USER_UNKNOWN) from None
        if uid == 0:
            raise PamError("Root login identities are not accepted", PAM_PERM_DENIED)
        if self._native_policy:
            validate_pam_policy()
        self._api = self._api or LibPam()
        # Keep both callback and conversation strongly referenced until pam_end.
        self._callback = ConversationCallback(self._api.conversation)
        self._conversation = PamConversation(self._callback, None)
        try:
            self._checked("pam_start", self._api.start(
                PAM_SERVICE_NAME, self.user, C.byref(self._conversation), C.byref(self._handle)))
            if not self._handle.value:
                raise PamError("pam_start returned no handle", PAM_PERM_DENIED)
            for kind, value in ((PAM_RHOST, self.rhost), (PAM_RUSER, self.ruser), (PAM_TTY, self.tty)):
                self._checked("pam_set_item", self._api.set_item(self._handle, kind, C.cast(C.c_char_p(value), C.c_void_p)))
            # A required password renewal is a refusal, never an implicit bypass
            # or a password prompt after public-key authentication.
            self._checked("pam_acct_mgmt", self._api.acct_mgmt(self._handle, PAM_SILENT))
            self._identity()
        except BaseException as error:
            self.close(suppress=True)
            if self.cleanup_errors and hasattr(error, "add_note"):
                error.add_note("PAM cleanup: " + "; ".join(self.cleanup_errors))
            raise

    def open(self):
        self._begin()
        try:
            # SSH key possession has already been checked independently. This
            # fixed PAM service deliberately denies pam_authenticate and has
            # no authentication credentials to establish or delete.
            self._session_attempted = True
            self._checked("pam_open_session", self._api.open_session(self._handle, PAM_SILENT))
            self._identity()
            self._opened = True
            return self
        except BaseException as error:
            self.close(suppress=True)
            if self.cleanup_errors and hasattr(error, "add_note"):
                error.add_note("PAM cleanup: " + "; ".join(self.cleanup_errors))
            raise

    def environment(self):
        if not self._opened or self._closed:
            raise RuntimeError("PAM environment is only available for an open session")
        values = {}
        for key in PAM_ENVIRONMENT:
            value = self._api.getenv(self._handle, key.encode("ascii"))
            if value is not None:
                if len(value) > 8192:
                    raise ValueError("PAM environment value exceeds the session limit")
                values[key] = value.decode("utf-8", "surrogateescape")
        return values

    def close(self, *, suppress=False):
        if self._closed:
            return
        self._closed = True
        if not self._handle.value:
            return
        # Teardown must remain in the privileged monitor, not its setuid child.
        try:
            _require_root()
        except BaseException:
            self._closed = False
            raise

        def cleanup(name, function, *args):
            try:
                code = int(function(*args))
                if code != PAM_SUCCESS:
                    self.cleanup_errors.append(f"{name} returned PAM {code}")
            except BaseException as error:
                self.cleanup_errors.append(f"{name}: {type(error).__name__}")

        try:
            if self._session_attempted:
                cleanup("pam_close_session", self._api.close_session, self._handle, PAM_SILENT)
        finally:
            cleanup("pam_end", self._api.end, self._handle, self._status)
            self._handle = C.c_void_p()
            self._opened = False
        if self.cleanup_errors and not suppress:
            raise PamError("PAM cleanup", PAM_PERM_DENIED, "; ".join(self.cleanup_errors))

    def __enter__(self):
        return self.open()

    def __exit__(self, kind, error, traceback):
        self.close(suppress=error is not None)
        if error is not None and self.cleanup_errors and hasattr(error, "add_note"):
            error.add_note("PAM cleanup: " + "; ".join(self.cleanup_errors))
        return False


def check_account(user, *, rhost, ruser=None, _api=None):
    """Apply account policy before SSH_USERAUTH_SUCCESS, without a session.

    The privileged broker calls this only after independently validating the
    client's signed key-possession proof.  No credentials, scope, loginuid or
    last-login record are established until PamSession.open() in the eventual
    authenticated session monitor.  A second account check there closes the
    gap if policy changed between authentication and channel creation.
    """
    transaction = PamSession(user, rhost=rhost, ruser=ruser, _api=_api)
    try:
        transaction._begin()
    except BaseException:
        # _begin already closes a partially opened transaction.
        raise
    else:
        transaction.close()


class _ExitStatus(C.Structure):
    _fields_ = [("termination", C.c_int16), ("exit", C.c_int16)]


class _RecordTime(C.Structure):
    _fields_ = [("seconds", C.c_uint32), ("microseconds", C.c_int32)]


class UtmpRecord(C.Structure):
    """Debian 13 glibc amd64 utmpx record; verified against system headers.

    This is deliberately not advertised as a portable C ABI.  The installer
    already targets Debian amd64; unsupported layouts fail before any write.
    The 32-bit compatible ut_session/time fields are required even on amd64.
    """
    _fields_ = [("ut_type", C.c_int16), ("ut_pid", C.c_int32), ("ut_line", C.c_char * 32),
                ("ut_id", C.c_char * 4), ("ut_user", C.c_char * 32), ("ut_host", C.c_char * 256),
                ("ut_exit", _ExitStatus), ("ut_session", C.c_int32), ("ut_tv", _RecordTime),
                ("ut_addr_v6", C.c_int32 * 4), ("reserved", C.c_char * 20)]


def _accounting_abi():
    if (sys.platform != "linux" or platform.machine() != "x86_64"
            or platform.libc_ver()[0] != "glibc" or C.sizeof(UtmpRecord) != 384
            or UtmpRecord.ut_tv.offset != 340 or UtmpRecord.ut_addr_v6.offset != 348):
        raise RuntimeError("Login accounting requires the validated Debian glibc amd64 ABI")


def _stamp(record):
    now = time.time_ns()
    seconds, nanos = divmod(now, 1_000_000_000)
    if not 0 <= seconds <= 0xFFFFFFFF:
        raise OverflowError("Timestamp exceeds the validated utmp ABI")
    record.ut_tv.seconds, record.ut_tv.microseconds = seconds, nanos // 1000


def _record_id(record):
    # c_char-array attribute access truncates at NUL; IDs are all four bytes.
    return C.string_at(C.addressof(record) + UtmpRecord.ut_id.offset, 4)


def _trusted_database(info):
    allowed_groups = {0, grp.getgrnam("utmp").gr_gid}
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
            or info.st_mode & 0o002 or (info.st_mode & 0o020 and info.st_gid not in allowed_groups)):
        raise PermissionError("Login accounting requires a root-owned regular system database")


def _database(path):
    # The production path is fixed; no pathname from the SSH client is used.
    for parent in (path.parent, *path.parent.parents):
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise PermissionError("Untrusted login-accounting directory")
    flags = os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        try:
            fd = os.open(path, flags | os.O_CREAT | os.O_EXCL, 0o664)
        except FileExistsError:
            fd = os.open(path, flags)
        else:
            try:
                os.fchown(fd, 0, grp.getgrnam("utmp").gr_gid)
                os.fchmod(fd, 0o664)
            except BaseException:
                os.close(fd)
                raise
    try:
        _trusted_database(os.fstat(fd))
        return fd
    except BaseException:
        os.close(fd)
        raise


@contextmanager
def _accounting_files(paths):
    descriptors = []
    deadline = time.monotonic() + 2.0
    try:
        for path in paths:
            fd = _database(path)
            descriptors.append(fd)
            # POSIX record locks interoperate with libc's utmp locking.
            while True:
                try:
                    fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError("Login accounting database is locked") from None
                    time.sleep(0.01)
        yield descriptors
    finally:
        for fd in reversed(descriptors):
            os.close(fd)  # Releases this process's record locks as well.


def _write_at(fd, block, offset):
    remaining = memoryview(block)
    while remaining:
        count = os.pwrite(fd, remaining, offset)
        if count <= 0:
            raise OSError("Incomplete login-accounting write")
        offset += count
        remaining = remaining[count:]


class LoginAccounting:
    """Current PTY login/logout records in the fixed root-owned utmp database.

    Create only for the actual /dev/pts device allocated by the broker and the
    corresponding child PID.  Pipe-only SSH commands do not invent a terminal.
    Debian's pam_wtmpdb in common-session owns persistent login history;
    pam_lastlog2 records the latest login. Never append legacy /var/log/wtmp.
    A logout changes only this object's own line, PID and four-byte record ID.
    `_paths` is an internal isolated-test seam, never a command-line parameter.
    """
    def __init__(self, user, tty, pid, rhost, *, _paths=None):
        self.user, self.tty, self.remote = _user(user), _terminal(tty), _remote(rhost)
        if tty is None or int(tty.rsplit("/", 1)[1]) > 0xFFFFFF:
            raise ValueError("An allocated PTY is required for login accounting")
        if type(pid) is not int or not 1 <= pid <= 0x7FFFFFFF:
            raise ValueError("A valid session child PID is required")
        self.pid = pid
        self.line = self.tty.removeprefix(b"/dev/")
        self.paths = tuple(_paths) if _paths is not None else (Path("/run/utmp"),)
        if len(self.paths) != 1:
            raise ValueError("Only the current-session utmp database is managed here")
        self._record = None
        self._closed = False

    @staticmethod
    def _records(fd):
        size = os.fstat(fd).st_size
        unit = C.sizeof(UtmpRecord)
        if size % unit or size > 16 * 1024 * 1024:
            raise ValueError("Invalid or oversized utmp database")
        raw = os.pread(fd, size, 0)
        if len(raw) != size:
            raise OSError("Incomplete utmp database read")
        return raw, [UtmpRecord.from_buffer_copy(raw[i:i + unit]) for i in range(0, len(raw), unit)]

    @staticmethod
    def _publish(utmp, old, offset, record):
        block = bytes(record)
        try:
            _write_at(utmp, block, offset)
            os.fsync(utmp)
        except BaseException:
            # The lock remains held. Restore only this write, never another
            # user's concurrent records. Rollback failures propagate to caller.
            _write_at(utmp, old, 0)
            os.ftruncate(utmp, len(old))
            os.fsync(utmp)
            raise

    def open(self):
        _require_root()
        _accounting_abi()
        if self._record is not None or self._closed:
            raise RuntimeError("A login record may only be opened once")
        info = os.stat(self.tty, follow_symlinks=False)
        if not stat.S_ISCHR(info.st_mode):
            raise PermissionError("Login accounting requires an actual PTY device")
        with _accounting_files(self.paths) as (utmp,):
            old, records = self._records(utmp)
            record = UtmpRecord()
            record.ut_type, record.ut_pid = 7, self.pid  # USER_PROCESS
            record.ut_line, record.ut_user, record.ut_host = self.line, self.user[:32], self.remote
            record.ut_id = b"h" + int(self.line.rsplit(b"/", 1)[1]).to_bytes(3, "big")
            used = {_record_id(item) for item in records if item.ut_line != self.line}
            for _ in range(32):
                if _record_id(record) not in used:
                    break
                record.ut_id = b"h" + os.urandom(3)
            else:
                raise RuntimeError("Could not assign a unique login record ID")
            try:
                record.ut_session = os.getsid(self.pid)
            except ProcessLookupError:
                record.ut_session = self.pid  # A very short command already ended.
            address = ipaddress.ip_address(self.remote.decode("ascii")).packed
            C.memmove(C.addressof(record) + UtmpRecord.ut_addr_v6.offset, address.ljust(16, b"\x00"), 16)
            _stamp(record)
            same_line = next((i for i, item in enumerate(records) if item.ut_line == self.line), None)
            free_slot = next((i for i, item in enumerate(records) if item.ut_type in (0, 8)), len(records))
            offset = (same_line if same_line is not None else free_slot) * C.sizeof(UtmpRecord)
            self._publish(utmp, old, offset, record)
            self._record = record
        return self

    def close(self):
        if self._closed or self._record is None:
            self._closed = True
            return
        _require_root()
        _accounting_abi()
        with _accounting_files(self.paths) as (utmp,):
            old, records = self._records(utmp)
            current = next(((i, item) for i, item in enumerate(records)
                            if item.ut_type == 7 and item.ut_pid == self.pid
                            and item.ut_line == self.line and _record_id(item) == _record_id(self._record)), None)
            if current is not None:
                index, record = current
                record.ut_type = 8  # DEAD_PROCESS
                record.ut_user, record.ut_host = b"", b""
                C.memset(C.addressof(record) + UtmpRecord.ut_addr_v6.offset, 0, 16)
                _stamp(record)
                self._publish(utmp, old, index * C.sizeof(UtmpRecord), record)
        self._closed = True

    def __enter__(self):
        return self.open()

    def __exit__(self, kind, error, traceback):
        try:
            self.close()
        except BaseException as cleanup_error:
            if error is None:
                raise
            if hasattr(error, "add_note"):
                error.add_note(f"Login accounting cleanup: {type(cleanup_error).__name__}")
        return False
