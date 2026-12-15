"""Package-removal guard. Runs before dpkg removes the recovery executable."""
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import stat
import subprocess
import sys

STATE = Path("/var/lib/hotstone-login")
LOCK = Path("/run/hotstone-login-setup.lock")
PROC = Path("/proc")
SYSTEMD = Path("/run/systemd/system")
OWNER = 0


def require_independent_access(action="migration"):
    """Installer entry point; no state change except consuming removal consent."""
    if not SYSTEMD.is_dir() or os.path.realpath(os.environ.get("DPKG_ROOT") or "/") != "/":
        return {"kind": "offline"}
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from setup_access import require_independent_access as require
    return require(action)


def authorize_local_removal():
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from setup_access import authorize_local_removal as authorize
    return authorize()


def _pending():
    # A dangling symlink or malformed journal also requires explicit recovery.
    path = STATE / "openssh-pending.json"
    return path.exists() or path.is_symlink()


def _fresh_install_rollback(inherited):
    """Narrow exception for undoing this installer's never-committed first install.

The real ancestor-owned kernel FLOCK is mandatory. A claimed environment flag,
PID or a legacy/replacement journal can never enable this exception.
"""
    if not inherited:
        return False
    path = STATE / 'installation-pending.json'
    try:
        directory = STATE.lstat()
        if not stat.S_ISDIR(directory.st_mode) or directory.st_uid != OWNER or directory.st_mode & 0o077:
            return False
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        with os.fdopen(fd, 'rb') as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != OWNER or info.st_nlink != 1 or info.st_mode & 0o077):
                return False
            data = stream.read(1024 * 1024 + 1)
        if len(data) > 1024 * 1024:
            return False
        value = json.loads(data)
        if (not isinstance(value, dict) or value.get('schema') != 3 or value.get('mode') != 'start'
                or value.get('phase') == 'committed'):
            return False
        for name in ('service', 'socket'):
            previous = value.get(name)
            if not isinstance(previous, dict) or previous.get('active') is not False:
                return False
        packages = value.get('packages')
        if not isinstance(packages, list) or not packages:
            return False
        seen = {}
        for item in packages:
            if (not isinstance(item, list) or len(item) != 2 or item[0] not in ('hotstone-login', 'libsshhs-server1')
                    or not isinstance(item[1], str) or item[0] in seen):
                return False
            seen[item[0]] = item[1]
        if seen.get('hotstone-login') != '':
            return False
        stage = Path(value['stage'])
        if not stage.is_absolute() or stage.parent != STATE.parent or not stage.name.startswith('hotstone-setup-'):
            return False
        info = stage.lstat()
        # Installer staging permits traversal (0711) so the selected account
        # can reach its own 0700 child. It must remain root-owned and neither
        # readable nor writable by group/others.
        return stat.S_ISDIR(info.st_mode) and info.st_uid == OWNER and not info.st_mode & 0o066
    except (OSError, ValueError, KeyError, TypeError):
        return False


def _ancestor_owns_lock(info):
    """The installer's own dpkg child may reuse its already held setup lock.

    Environment variables and journal contents are not evidence of ownership.
    Match the kernel's FLOCK inode/device and a real root process ancestor.
    """
    ancestors, pid = set(), os.getppid()
    for _ in range(64):
        if pid <= 1 or pid in ancestors:
            break
        directory = PROC / str(pid)
        try:
            data = (directory / "status").read_text()
            uid = next(line for line in data.splitlines() if line.startswith("Uid:"))
            if {int(value) for value in uid.split()[1:]} != {OWNER}:
                break
            ancestors.add(pid)
            pid = int((directory / "stat").read_text().rpartition(") ")[2].split()[1])
        except (OSError, ValueError, IndexError, StopIteration):
            return False
    try:
        records = (PROC / "locks").read_text().splitlines()
    except OSError:
        return False
    for line in records:
        fields = line.split()
        if len(fields) < 8 or fields[1:4] != ["FLOCK", "ADVISORY", "WRITE"]:
            continue
        try:
            owner = int(fields[4])
            major, minor, inode = fields[5].split(":")
            matched = (int(major, 16), int(minor, 16), int(inode)) == (
                os.major(info.st_dev), os.minor(info.st_dev), info.st_ino)
            if owner in ancestors and matched and fields[6:8] == ["0", "EOF"]:
                return True
        except (ValueError, IndexError):
            continue
    return False


@contextmanager
def removal_lock():
    fd = os.open(LOCK, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        if (info.st_uid != OWNER or not stat.S_ISREG(info.st_mode)
                or info.st_nlink != 1 or info.st_mode & 0o022):
            raise PermissionError("Untrusted HotStone setup lock")
        inherited = False
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            if not _ancestor_owns_lock(info):
                raise RuntimeError("HotStone setup is active. Wait for it to finish before removing the package.") from None
            inherited = True
        yield inherited
    finally:
        os.close(fd)


def _ctl(*arguments):
    return subprocess.run(["systemctl", *arguments], capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL,
                          env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C",
                               "SYSTEMD_PAGER": "", "SYSTEMD_COLORS": "0"})


def _stop_disable(unit, *, disable=True):
    status = _ctl("show", "--property=LoadState", "--value", unit)
    if status.returncode:
        raise RuntimeError(f"Cannot inspect {unit} before package removal: {status.stderr.strip()}")
    if status.stdout.strip() == "not-found":
        return
    actions = [("stop", unit)]
    if disable:
        actions.append(("disable", unit))
    for arguments in actions:
        result = _ctl(*arguments)
        if result.returncode:
            raise RuntimeError(f"systemctl {' '.join(arguments)}: {result.stderr.strip()}")


def remove():
    with removal_lock() as inherited:
        if _pending():
            raise RuntimeError("OpenSSH handover is pending. Run hotstone-login-setup --rollback-openssh before removing the package.")
        if not inherited and any((STATE / name).exists() or (STATE / name).is_symlink()
                                 for name in ("installation-pending.json", "account-pending.json")):
            raise RuntimeError("An interrupted HotStone setup needs --recover before package removal.")
        if SYSTEMD.is_dir() and os.path.realpath(os.environ.get("DPKG_ROOT") or "/") == "/":
            if not _fresh_install_rollback(inherited):
                require_independent_access(action="removal")
            _stop_disable("hotstone-login.socket")
            _stop_disable("hotstone-login.service")
            _stop_disable("hotstone-login-restore-openssh.timer", disable=False)
            _stop_disable("hotstone-login-restore-openssh.service")
        # Never kill session scopes, delete accounts, or remove private key data.


if __name__ == "__main__":
    try:
        if sys.argv[1:] != ["--remove"] or os.geteuid() != OWNER:
            raise PermissionError("This package-removal guard requires root and --remove")
        remove()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        try:
            print(str(error), file=sys.stderr, flush=True)
        except OSError:
            pass
        sys.exit(1)
