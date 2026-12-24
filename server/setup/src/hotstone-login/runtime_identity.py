"""Keep a running supervisor and its on-disk child code in one generation.

The live listener holds a shared kernel lock. Package preinst takes its
exclusive side and leaves package-changing in place until postinst succeeds.
A content identity is a second guard against edits outside package management.
It is a consistency check, not a publisher signature or a root compromise guard.
"""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

OWNER = 0
CODE_LOCK = Path('/run/hotstone-login-code.lock')
PACKAGE_MARKER = Path('/var/lib/hotstone-login/package-changing')
NATIVE_PACKAGE_MARKER = Path('/var/lib/hotstone-login/native-package-changing')
PACKAGE_MARKER_BYTES = b'hotstone-login package configuration is incomplete\n'
SYSTEMD = Path('/run/systemd/system')
SYSTEMCTL = '/usr/bin/systemctl'
MAX_MODULE_SIZE = 1024 * 1024
MAX_MODULES = 128
UPGRADE_MESSAGE = (
    'HotStone: running program code must not be replaced. '
    'Use the bundled install.sh from an independently verified OpenSSH session '
    'or a server console; it checks access and stops HotStone before the update. '
    'Do not stop the service from your only HotStone session. / '
    'Laufenden Programmcode nicht ersetzen. install.sh über einen unabhängigen '
    'OpenSSH-Zugang oder die Serverkonsole starten. HotStone nicht aus dem '
    'einzigen HotStone-Zugang stoppen.'
)


def _lock_file(path, owner):
    path = Path(path)
    info = path.parent.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != owner or info.st_mode & 0o022:
        raise PermissionError('Untrusted runtime code lock directory')
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
    info = os.fstat(fd)
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner or info.st_nlink != 1
            or info.st_mode & 0o077):
        os.close(fd)
        raise PermissionError('Untrusted runtime code lock')
    return fd


class RuntimeLease:
    def __init__(self, fd):
        self.fd = fd

    @classmethod
    def acquire(cls, *, path=CODE_LOCK, marker=PACKAGE_MARKER,
                native_marker=NATIVE_PACKAGE_MARKER, owner=0):
        fd = _lock_file(path, owner)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise RuntimeError('HotStone package transition is active; listener start refused') from error
            for candidate in (marker, native_marker):
                try:
                    Path(candidate).lstat()
                except FileNotFoundError:
                    continue
                raise RuntimeError('HotStone package configuration is incomplete; finish package recovery first')
            return cls(fd)
        except BaseException:
            os.close(fd)
            raise

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None


def _digest(path, *, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= limit:
            raise RuntimeError('Invalid runtime code file: ' + str(path))
        value = hashlib.sha256()
        total = 0
        while chunk := stream.read(1024 * 1024):
            total += len(chunk)
            if total > limit:
                raise RuntimeError('Runtime code file grew beyond its bound')
            value.update(chunk)
        after = os.fstat(stream.fileno())
    if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
        raise RuntimeError('Runtime code changed while its identity was read')
    return value.hexdigest()


class CodeIdentity:
    def __init__(self, directory, library):
        self.directory = Path(directory).resolve(strict=True)
        self.library = Path(library).absolute()
        self.files = self._current()
        self.sha256 = hashlib.sha256(json.dumps(self.files, sort_keys=True).encode()).hexdigest()

    def _current(self):
        paths = sorted(self.directory.glob('*.py'))
        if not paths or len(paths) > MAX_MODULES:
            raise RuntimeError('Invalid runtime module set')
        values = {path.name: _digest(path, limit=MAX_MODULE_SIZE) for path in paths}
        library = self.library.resolve(strict=True)
        values['native-library-path'] = str(library)
        values['native-library-sha256'] = _digest(library, limit=64 * 1024 * 1024)
        return values

    def verify(self):
        try:
            current = self._current()
        except (OSError, RuntimeError) as error:
            raise RuntimeError('HotStone runtime code became unavailable; no mixed-version broker will start') from error
        if current != self.files:
            raise RuntimeError('HotStone runtime code changed; no mixed-version broker will start. ' + UPGRADE_MESSAGE)


def require_stopped_units(*, systemd=SYSTEMD, run=subprocess.run):
    """The active-state check also covers older supervisors without the lease."""
    if not Path(systemd).is_dir():
        return
    command = [SYSTEMCTL, 'list-units', '--all', '--plain', '--no-legend', '--no-pager', 'hotstone-login@*.service']
    result = run(command, capture_output=True, text=True, timeout=10)
    if result.returncode:
        raise RuntimeError('Cannot establish HotStone service state before package change')
    units = {'hotstone-login.service', 'hotstone-login.socket'}
    for line in result.stdout.splitlines():
        name = line.split()[0]
        if not (name.startswith('hotstone-login@') and name.endswith('.service')):
            raise RuntimeError('Unexpected HotStone instance status')
        units.add(name)
    for unit in sorted(units):
        result = run([SYSTEMCTL, 'show', '--no-pager', '--property=LoadState,ActiveState,MainPID,ControlPID', unit],
                     capture_output=True, text=True, timeout=10)
        if result.returncode:
            raise RuntimeError('Cannot establish HotStone service state before package change')
        fields = dict(line.split('=', 1) for line in result.stdout.splitlines() if '=' in line)
        if (fields.get('LoadState') not in ('loaded', 'not-found', 'masked')
                or fields.get('ActiveState') not in ('inactive', 'failed')
                or fields.get('MainPID', '0') != '0' or fields.get('ControlPID', '0') != '0'):
            raise RuntimeError(UPGRADE_MESSAGE)


def _write_package_marker(path, owner):
    """Seal the prerm/preinst gap, including upgrades to an older package."""
    path = Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.parent.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != owner or info.st_mode & 0o022:
        raise PermissionError('Untrusted package transition marker directory')
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix='.package-changing-', delete=False) as stream:
        temporary = Path(stream.name)
        try:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(PACKAGE_MARKER_BYTES)
            stream.flush()
            os.fsync(stream.fileno())
            os.replace(temporary, path)
            directory = os.open(path.parent, os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            temporary.unlink(missing_ok=True)


def require_package_change_safe():
    if os.geteuid() != OWNER:
        raise PermissionError('Package runtime guard requires root')
    fd = _lock_file(CODE_LOCK, OWNER)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise RuntimeError(UPGRADE_MESSAGE) from error
        require_stopped_units()
        # A successor preinst may be from an older package that has no code
        # lease support. Keep the start barrier after prerm exits, not merely
        # while this short-lived process still holds its FLOCK.
        _write_package_marker(PACKAGE_MARKER, OWNER)
    finally:
        os.close(fd)


if __name__ == '__main__':
    if sys.argv[1:] != ['--package-check']:
        raise SystemExit('Expected --package-check')
    try:
        require_package_change_safe()
    except Exception as error:
        print(str(error), file=sys.stderr)
        raise SystemExit(1) from None
