"""Read-only PAM policy and Debian 13 login-history checks.

No configuration is rewritten, no PAM module is executed here, and SQLite is
opened with mode=ro. The production probe supplies the real login/logout that
is then checked. `_read` and `_path` are internal isolated-test seams only.

Debian source references (0.73.0-3+deb13u1):
  wtmpdb/debian/pam-configs/wtmpdb: optional pam_wtmpdb.so skip_if=sshd
  wtmpdb/lib/sqlite.c: strict wtmp table, timestamps in microseconds
  wtmpdb/include/wtmpdb.h: USER_PROCESS is 3, not legacy utmp's 7
"""
from contextlib import contextmanager
from dataclasses import dataclass
import ipaddress
import os
from pathlib import Path
import re
import shlex
import sqlite3
import stat
import time

PAM_DIRECTORY = Path('/etc/pam.d')
PAM_SERVICE = 'hotstone-login'
HISTORY_DATABASE = Path('/var/log/wtmp.db')
HISTORY_USER_PROCESS = 3


def _require_root():
    if os.geteuid() != 0:
        raise PermissionError('Login policy/history inspection requires root')


def _trusted_parents(path):
    for parent in (path.parent, *path.parent.parents):
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise PermissionError('Login policy/history requires protected root-owned directories')


def _trusted_file(path, *, missing=False):
    """Check every link and parent before selecting a protected regular file."""
    path = Path(path)
    if not path.is_absolute():
        raise ValueError('An absolute policy/history path is required')
    for _ in range(9):
        _trusted_parents(path)
        try:
            info = path.lstat()
        except FileNotFoundError:
            if missing:
                return None
            raise
        if not stat.S_ISLNK(info.st_mode):
            break
        if info.st_uid != 0:
            raise PermissionError('Untrusted login policy/history symbolic link')
        target = Path(os.readlink(path))
        # Normalize relative dots without following an unchecked link. Each
        # subsequent link and its directory ownership is inspected above.
        path = Path(os.path.abspath(path.parent / target))
    else:
        raise PermissionError('Cyclic or excessively nested login policy/history symbolic links')
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
            or info.st_nlink != 1 or info.st_mode & 0o022):
        raise PermissionError('Login policy/history requires a protected root-owned regular file')
    return path, info


def _read_pam_file(name):
    checked = _trusted_file(PAM_DIRECTORY / name)
    path, before = checked
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        after = os.fstat(fd)
        if (after.st_dev, after.st_ino) != (before.st_dev, before.st_ino):
            raise PermissionError('PAM policy changed while it was inspected')
        if after.st_size > 65536:
            raise ValueError('PAM policy file exceeds the supported size')
        with os.fdopen(fd, 'r', encoding='utf-8', closefd=False) as stream:
            value = stream.read(65537)
        if len(value.encode('utf-8')) > 65536:
            raise ValueError('PAM policy file exceeds the supported size')
        return value
    finally:
        os.close(fd)


def validate_pam_policy(*, _read=None):
    """Check the fixed service without overriding an administrator's policy.

    This verifies configured accounting, not the outcome of optional modules.
    verify_login_history() independently checks the real production probe.
    """
    read = _read or _read_pam_file
    cache = {}

    def walk(name, requested, chain=()):
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', name):
            raise ValueError('Unsupported PAM include name')
        if name in chain or len(chain) >= 16:
            raise ValueError('Cyclic or excessively nested PAM policy')
        if name not in cache:
            if len(cache) >= 32:
                raise ValueError('PAM policy includes too many files')
            cache[name] = read(name)
        value = cache[name]
        if '\x00' in value or len(value.encode('utf-8')) > 65536:
            raise ValueError('Invalid or oversized PAM policy')
        logical = value.replace('\\\n', ' ')
        for number, line in enumerate(logical.splitlines(), 1):
            line = line.split('#', 1)[0].strip()
            if not line:
                continue
            if re.match(r'@include\s', line):
                fields = line.split()
                if len(fields) != 2:
                    raise ValueError('Malformed PAM include')
                yield from walk(fields[1], requested, (*chain, name))
                continue
            match = re.fullmatch(r'(-?(?:auth|account|password|session))\s+'
                                 r'(\[[^]]+\]|\S+)\s+(\S+)(?:\s+(.*))?', line)
            if not match:
                raise ValueError(f'Unsupported PAM syntax in {name}:{number}')
            kind, control, module, arguments = match.groups()
            if kind.lstrip('-') != requested:
                continue
            if control in ('include', 'substack'):
                if arguments:
                    raise ValueError('PAM includes cannot have module arguments')
                yield from walk(module, requested, (*chain, name))
            else:
                yield name, number, control, module, shlex.split(arguments or '')

    auth = list(walk(PAM_SERVICE, 'auth'))
    if (len(auth) != 1 or Path(auth[0][3]).name != 'pam_deny.so'
            or auth[0][2] not in ('required', 'requisite')):
        raise PermissionError('HotStone PAM auth must contain only required pam_deny.so; '
                              'merge the supplied policy with the local configuration before retrying')
    accounting = []
    for name, line, control, module, options in walk(PAM_SERVICE, 'session'):
        if Path(module).name != 'pam_wtmpdb.so':
            continue
        if control not in ('optional', 'required', 'requisite'):
            raise PermissionError('Unsupported conditional wtmpdb accounting policy')
        disabled = False
        for option in options:
            if option.startswith('skip_if='):
                disabled |= PAM_SERVICE in option.partition('=')[2].split(',')
            elif option.startswith('database='):
                if option.partition('=')[2] != str(HISTORY_DATABASE):
                    raise PermissionError('HotStone login history must use the standard Debian wtmpdb database')
            elif option not in ('silent', 'debug'):
                raise PermissionError('Unknown wtmpdb module option prevents reliable verification')
        if not disabled:
            accounting.append({'file': name, 'line': line, 'control': control})
    if len(accounting) != 1:
        raise PermissionError('Exactly one active pam_wtmpdb.so session entry is required for HotStone; '
                              'review pam-auth-update/common-session and avoid duplicate entries. '
                              'No local PAM configuration was changed')
    return {'service': PAM_SERVICE, 'auth': 'pam_deny.so', 'wtmpdb': accounting[0],
            'files_checked': sorted(cache)}


@dataclass(frozen=True)
class LoginHistorySnapshot:
    highest_id: int
    started_at_us: int
    identity: tuple[int, int] | None = None


@contextmanager
def _history_connection(path, *, missing=False):
    checked = _trusted_file(path, missing=missing)
    if checked is None:
        yield None, None
        return
    resolved, before = checked
    fd = os.open(resolved, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        opened = os.fstat(fd)
        if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
            raise PermissionError('Login history was replaced while being inspected')
        header = os.read(fd, 100)
    finally:
        os.close(fd)
    # Debian's wtmpdb uses the normal rollback journal. Even a mode=ro WAL
    # reader can create/update -shm, which would violate this verifier's
    # read-only contract. A locally changed journal mode therefore fails
    # closed instead of silently ignoring committed WAL data (immutable=1).
    if header.startswith(b'SQLite format 3\x00') and 2 in header[18:20]:
        raise RuntimeError('Read-only history verification requires the standard wtmpdb rollback journal mode')
    # Inspect any SQLite sidecars as well; they may contribute committed data.
    for suffix in ('-wal', '-shm', '-journal'):
        _trusted_file(Path(str(resolved) + suffix), missing=True)
    connection = sqlite3.connect(resolved.as_uri() + '?mode=ro', uri=True, timeout=2.0)
    try:
        after = resolved.lstat()
        if (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino):
            raise PermissionError('Login history was replaced while being opened')
        connection.execute('PRAGMA query_only=ON')
        connection.execute('PRAGMA trusted_schema=OFF')
        deadline = time.monotonic() + 2.0
        connection.set_progress_handler(lambda: int(time.monotonic() > deadline), 1000)
        yield connection, (after.st_dev, after.st_ino)
    finally:
        connection.close()


def snapshot_login_history(*, _path=None):
    """Read the current highest ID; a never-created database has baseline zero."""
    _require_root()
    started = time.time_ns() // 1000
    with _history_connection(_path or HISTORY_DATABASE, missing=True) as (connection, identity):
        if connection is None:
            return LoginHistorySnapshot(0, started)
        if connection.execute('PRAGMA page_count').fetchone()[0] == 0:
            return LoginHistorySnapshot(0, started, identity)
        highest, = connection.execute('SELECT COALESCE(MAX(ID), 0) FROM wtmp').fetchone()
    if type(highest) is not int or highest < 0:
        raise ValueError('Invalid login-history high-water mark')
    return LoginHistorySnapshot(highest, started, identity)


def verify_login_history(snapshot, *, user, rhost='127.0.0.1', tty=None, _path=None):
    """Require a newly completed real PTY login after a production probe.

    The probe must have finished before this call; a missing logout is a failed
    check. No row, database, schema, WAL or user account is created by this API.
    """
    _require_root()
    if (not isinstance(snapshot, LoginHistorySnapshot)
            or type(snapshot.highest_id) is not int or snapshot.highest_id < 0
            or type(snapshot.started_at_us) is not int or snapshot.started_at_us < 0):
        raise ValueError('A valid pre-probe login-history snapshot is required')
    if (not isinstance(user, str) or user == 'root'
            or not re.fullmatch(r'[a-zA-Z_][a-zA-Z_0-9.-]*[$]?', user)):
        raise ValueError('An explicit non-root probe account is required')
    remote = str(ipaddress.ip_address(rhost))
    expected_tty = None
    if tty is not None:
        if not isinstance(tty, str) or not re.fullmatch(r'(?:/dev/)?pts/[0-9]{1,10}', tty):
            raise ValueError('The actual probe PTY is required')
        expected_tty = tty.removeprefix('/dev/')
    with _history_connection(_path or HISTORY_DATABASE) as (connection, identity):
        if snapshot.identity is not None and snapshot.identity != identity:
            raise RuntimeError('Login history rotated during the probe; repeat the production probe')
        rows = connection.execute(
            'SELECT ID, Login, Logout, TTY FROM wtmp '
            'WHERE ID > ? AND Type = ? AND User = ? AND RemoteHost = ? AND Service = ? '
            'AND Login >= ? ORDER BY ID LIMIT 129',
            (snapshot.highest_id, HISTORY_USER_PROCESS, user, remote, PAM_SERVICE,
             snapshot.started_at_us)).fetchall()
    if len(rows) > 128:
        raise RuntimeError('Too many concurrent logins to identify the production probe safely')
    matches = [row for row in rows if isinstance(row[3], str)
               and re.fullmatch(r'pts/[0-9]{1,10}', row[3])
               and (expected_tty is None or row[3] == expected_tty)]
    if not matches:
        raise RuntimeError('No new HotStone PTY login was recorded in Debian wtmpdb')
    if expected_tty is not None and len(matches) != 1:
        raise RuntimeError('Duplicate history records for the probe PTY; review PAM module inclusion')
    if any(type(login) is not int or type(logout) is not int or logout < login
           for _, login, logout, _ in matches):
        raise RuntimeError('The production probe login has no completed wtmpdb logout')
    return {'database': str(HISTORY_DATABASE), 'service': PAM_SERVICE, 'user': user,
            'remote': remote, 'record_ids': [row[0] for row in matches],
            'ttys': [row[3] for row in matches], 'login_and_logout_recorded': True}
