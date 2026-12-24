"""Serialize the OpenSSH handover with live dpkg/APT transactions.

dpkg's pre-invoke hook runs BEFORE its database locks.  A durable process lease
therefore closes the pre-hook/database-lock gap; the handover also takes both
real POSIX dpkg locks to exclude transactions that started before this hook was
installed.  Leases remain live until the recorded dpkg process exits, including
all post-invoke hooks. If lease maintenance fails outside a handover, a verified
dpkg transaction is allowed with a warning; the handover's independent /proc
scan and real database locks remain mandatory. Recovery never invokes dpkg.
"""
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import stat
import sys
import syslog
import tempfile

OWNER = 0
STATE = Path('/var/lib/hotstone-login')
RUN = Path('/run/hotstone-login')
GATE = Path('/run/hotstone-login-package-gate.lock')
LEASES = RUN / 'package-transactions'
PROC = Path('/proc')
DPKG = Path('/usr/bin/dpkg')
DPKG_ADMIN = Path('/var/lib/dpkg')
SYSTEMD = Path('/run/systemd/system')
DPKG_CONFIG = Path('/etc/dpkg/dpkg.cfg.d/20-hotstone-handover')
WRAPPER = Path('/usr/lib/hotstone-login/hotstone-package-guard')
DPKG_CONFIG_BYTES = ("# HotStone: protect a pending OpenSSH handover, including direct dpkg.\n"
    "pre-invoke=if [ -x /usr/lib/hotstone-login/hotstone-package-guard ]; then /usr/lib/hotstone-login/hotstone-package-guard --dpkg-pre; fi\n").encode()
MUTATIONS = frozenset(('unpack', 'configure', 'install', 'triggers-only', 'remove', 'purge',
                       'add-architecture', 'remove-architecture'))


class CoordinationBusy(RuntimeError):
    """The handover/package gate is currently held; never fail open."""


class PendingHandover(RuntimeError):
    """An unfinished handover must continue to exclude package changes."""


def _trusted_file(path, *, owner=OWNER, writable=False):
    flags = os.O_RDWR if writable else os.O_RDONLY
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner
                or info.st_nlink != 1 or info.st_mode & 0o022):
            raise PermissionError(f'Untrusted package-guard file: {path}')
        return fd
    except BaseException:
        os.close(fd)
        raise


def _directory(path):
    if not path.exists():
        if path.parent != path:
            _directory(path.parent)
        try:
            path.mkdir(mode=0o700)
        except FileExistsError:
            pass
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != OWNER or info.st_mode & 0o022:
        raise PermissionError(f'Untrusted package-guard directory: {path}')


@contextmanager
def coordination():
    _directory(GATE.parent)
    fd = os.open(GATE, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != OWNER
                or info.st_nlink != 1 or info.st_mode & 0o022):
            raise PermissionError('Untrusted HotStone package coordination lock')
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise CoordinationBusy('HotStone/package coordination is active; retry after it finishes.') from None
        yield
    finally:
        os.close(fd)


def _boot():
    return (PROC / 'sys/kernel/random/boot_id').read_text().strip()


def _process(pid):
    directory = PROC / str(pid)
    before = (directory / 'stat').read_text().rpartition(') ')[2].split()
    status = (directory / 'status').read_text()
    uids = next(line for line in status.splitlines() if line.startswith('Uid:'))
    if {int(value) for value in uids.split()[1:]} != {OWNER}:
        raise PermissionError('The package transaction is not owned by root')
    executable = os.readlink(directory / 'exe')
    info = (directory / 'exe').stat()
    after = (directory / 'stat').read_text().rpartition(') ')[2].split()
    if len(before) < 20 or len(after) < 20 or before[19] != after[19]:
        raise RuntimeError('Package process changed during verification')
    return dict(pid=int(pid), start=int(after[19]), parent=int(after[1]), state=after[0],
                executable=executable.removesuffix(' (deleted)'),
                exe_device=info.st_dev, exe_inode=info.st_ino)


def _dpkg_ancestor():
    seen, pid = set(), os.getppid()
    for _ in range(64):
        if pid <= 1 or pid in seen:
            break
        seen.add(pid)
        process = _process(pid)
        if process['executable'] == str(DPKG):
            return process
        pid = process['parent']
    raise PermissionError('The dpkg hook has no verified live root dpkg ancestor')


def _pending():
    path = STATE / 'openssh-pending.json'
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    # A symlink (including a dangling one), malformed file or unreadable state
    # never means "no handover". Other stat errors deliberately propagate.
    return True


def _ensure_not_pending():
    if _pending():
        raise PendingHandover('OpenSSH-Übergabe offen: Paketänderung blockiert. '
            'Pending OpenSSH handover: package changes are blocked. '
            'Confirm the new connection or run: sudo hotstone-login-setup --rollback-openssh')


def _lease_alive(value):
    if (not isinstance(value, dict) or value.get('schema') != 1
            or type(value.get('pid')) is not int or value['pid'] <= 1
            or type(value.get('start')) is not int or not isinstance(value.get('boot'), str)
            or value.get('executable') != str(DPKG)):
        raise ValueError('Malformed package transaction lease; inspect it before handover')
    if value['boot'] != _boot():
        return False
    try:
        fields = (PROC / str(value['pid']) / 'stat').read_text().rpartition(') ')[2].split()
        if len(fields) < 20:
            raise ValueError('Malformed package process identity')
        if int(fields[19]) != value['start'] or fields[0] == 'Z':
            return False
        current = _process(value['pid'])
    except FileNotFoundError:
        return False
    return (current['state'] != 'Z' and all(current[name] == value.get(name)
        for name in ('pid', 'start', 'executable', 'exe_device', 'exe_inode')))


def _leases():
    _directory(LEASES)
    result = []
    # A killed writer can leave an empty/partial NamedTemporaryFile. Only the
    # atomically published filename is a lease. Do not follow, read or rely on
    # abandoned temporary names, even if they are symlinks or directories.
    entries = [path for path in LEASES.iterdir() if not path.name.startswith('.lease-')]
    if len(entries) > 1024:
        raise RuntimeError('Too many package transaction records; inspect before handover')
    for path in entries:
        fd = _trusted_file(path, owner=OWNER)
        with os.fdopen(fd, 'rb') as stream:
            data = stream.read(16385)
        if len(data) > 16384:
            raise ValueError('Oversized package transaction record')
        value = json.loads(data)
        if _lease_alive(value):
            result.append(value)
        else:
            path.unlink()
    return result


def _save_lease(process):
    value = {'schema': 1, 'boot': _boot(), **process,
             'action': os.environ.get('DPKG_HOOK_ACTION', ''),
             'admindir': os.environ.get('DPKG_ADMINDIR', str(DPKG_ADMIN))}
    path = LEASES / f"{process['pid']}-{process['start']}.json"
    with tempfile.NamedTemporaryFile(dir=LEASES, prefix='.lease-', delete=False) as stream:
        temporary = Path(stream.name)
        try:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(json.dumps(value, sort_keys=True).encode() + b'\n')
            stream.flush()
            os.fsync(stream.fileno())
            os.replace(temporary, path)
            directory = os.open(LEASES, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            temporary.unlink(missing_ok=True)


def live_root():
    # dpkg provides this value for hooks. An image root must never affect host
    # services/leases; a spelling or symlink that still denotes / is live.
    return os.path.realpath(os.environ.get('DPKG_ROOT') or '/') == '/'


def _inactive_after_failure():
    """Independently establish that an internal error is outside a handover.

    The caller has already verified its live root dpkg ancestor. While that
    process exists, handover_barrier() must reject it even if no lease was
    written. Inspect the pending marker while holding the existing gate when
    possible. An absent gate cannot have a holder reachable through this path;
    a subsequent barrier still sees the live dpkg process and database locks.
    Unknown state or a held gate must never be treated as idle.
    """
    fd = None
    try:
        try:
            fd = os.open(GATE, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except FileNotFoundError:
            return not _pending()
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != OWNER or info.st_nlink != 1:
            return False
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return not _pending()
    except (OSError, ValueError, RuntimeError):
        return False
    finally:
        if fd is not None:
            os.close(fd)


def _warn_allowed(error):
    detail = ' '.join(str(error).split())[:1000]
    message = ('HotStone package guard: no pending handover or held gate; '
        'allowing this verified dpkg transaction despite a guard maintenance error: '
        f'{type(error).__name__}: {detail}. '
        'The next OpenSSH handover remains blocked until its guard checks pass.')
    # stderr reaches interactive dpkg/APT and automation logs; syslog also
    # reaches the system journal on Debian. Logging failure must not block an
    # otherwise permitted security update.
    try:
        print(message, file=sys.stderr, flush=True)
    except OSError:
        pass
    try:
        syslog.syslog(syslog.LOG_WARNING, message)
    except OSError:
        pass


def before_transaction():
    if not live_root():
        return
    # A non-booted image/chroot has no live handover to begin. Retain the block
    # if it nevertheless contains an unfinished handover journal (e.g. recovery
    # before systemd has completed startup); never disregard that record.
    if not SYSTEMD.is_dir() and not _pending():
        return
    if os.geteuid() != OWNER:
        raise PermissionError('The live package guard requires root')
    if os.environ.get('DPKG_HOOK_ACTION') not in MUTATIONS:
        raise PermissionError('Unexpected dpkg hook action')
    _ensure_not_pending()
    # Do not turn a forged direct invocation into an accepted transaction when
    # a bookkeeping error happens to exist. Ancestry validation is unconditional.
    process = _dpkg_ancestor()
    try:
        with coordination():
            _ensure_not_pending()
            _leases()
            _save_lease(process)
    except (CoordinationBusy, PendingHandover):
        raise
    except Exception as error:
        if not _inactive_after_failure():
            raise
        _warn_allowed(error)


def verify_installed_guard():
    for path, expected in ((DPKG_CONFIG, DPKG_CONFIG_BYTES),):
        fd = _trusted_file(path, owner=OWNER)
        with os.fdopen(fd, 'rb') as stream:
            if stream.read(len(expected) + 1) != expected:
                raise RuntimeError(f'The package handover guard is absent or changed: {path}')
    fd = _trusted_file(WRAPPER, owner=OWNER)
    try:
        if not os.fstat(fd).st_mode & 0o100:
            raise RuntimeError('The package handover guard is not executable')
    finally:
        os.close(fd)


def _existing_dpkg_processes():
    # Also catches a dpkg that loaded its configuration before hook installation
    # but has not acquired its database lock yet. New processes use the verified
    # hook above and serialize on coordination() before creating their lease.
    found = []
    for directory in PROC.iterdir():
        if not directory.name.isdecimal():
            continue
        try:
            if os.readlink(directory / 'exe').removesuffix(' (deleted)') != str(DPKG):
                continue
            item = _process(int(directory.name))
            if item['state'] != 'Z':
                found.append(item)
        except FileNotFoundError:
            continue
        except PermissionError:
            # Non-root processes cannot change the live dpkg database. If the
            # executable matched but root ownership cannot be checked, fail shut.
            try:
                status = (directory / 'status').read_text()
                uids = next(line for line in status.splitlines() if line.startswith('Uid:'))
                if OWNER in {int(value) for value in uids.split()[1:]}:
                    raise RuntimeError('Cannot verify an existing root dpkg process')
            except FileNotFoundError:
                pass
    return found


@contextmanager
def _database_locks():
    descriptors = []
    try:
        for name in ('lock-frontend', 'lock'):
            path = DPKG_ADMIN / name
            fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
            descriptors.append(fd)
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != OWNER
                    or info.st_nlink != 1 or info.st_mode & 0o022):
                raise PermissionError(f'Untrusted dpkg lock: {path}')
            try:
                fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise RuntimeError('A package transaction is already running. Finish it before the OpenSSH handover.') from None
        yield
    finally:
        for fd in reversed(descriptors):
            os.close(fd)


@contextmanager
def handover_barrier():
    """Keep package mutations excluded until PENDING is durable or rollback ends."""
    if os.geteuid() != OWNER:
        raise PermissionError('OpenSSH handover requires root')
    with coordination():
        verify_installed_guard()
        if _leases() or _existing_dpkg_processes():
            raise RuntimeError('A package transaction is already running. Finish it before the OpenSSH handover.')
        with _database_locks():
            yield


if __name__ == '__main__':
    try:
        if sys.argv[1:] != ['--dpkg-pre']:
            raise ValueError('Expected --dpkg-pre')
        before_transaction()
    except (OSError, RuntimeError, ValueError, StopIteration, IndexError) as error:
        try:
            print(f'HotStone: {error}', file=sys.stderr, flush=True)
        except OSError:
            pass
        raise SystemExit(1) from None
