"""Root-private OpenSSH recovery plans, independent of dpkg at rollback time.

Only a previously verified Debian ssh.service/ssh.socket is captured. Recovery
never runs a newly supplied unit: changed definitions are backed up and replaced
with the captured bytes; additional drop-ins are disabled for these units only.
OpenSSH configuration, host keys and other services are never rewritten.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat

from setup_config import STATE
from setup_system import ctl, save, write

UNITS = ("ssh.service", "ssh.socket")
EXECUTABLES = ("/usr/sbin/sshd", "/usr/lib/openssh/sshd-auth", "/usr/lib/openssh/sshd-session",
               "/usr/libexec/openssh/sshd-auth", "/usr/libexec/openssh/sshd-session")
SEARCH_PATHS = ("/etc/systemd/system.control", "/run/systemd/system.control",
                "/run/systemd/transient", "/run/systemd/generator.early",
                "/etc/systemd/system", "/etc/systemd/system.attached",
                "/run/systemd/system", "/run/systemd/system.attached",
                "/run/systemd/generator", "/usr/local/lib/systemd/system",
                "/usr/lib/systemd/system", "/lib/systemd/system",
                "/run/systemd/generator.late")
MAX_UNIT = 128 * 1024
MAX_EXECUTABLE = 32 * 1024 * 1024
_ROOT = Path("/")
_OWNER = 0


def _path(logical):
    value = Path(logical)
    if not value.is_absolute() or ".." in value.parts or "\0" in str(value):
        raise ValueError("Invalid absolute recovery path")
    return _ROOT / str(value).lstrip("/")


def _parents(path):
    """All parent components must remain controlled by root, including symlinks."""
    root = _ROOT.resolve(strict=True)
    lexical = path.parent
    while True:
        info = lexical.lstat()
        if info.st_uid != _OWNER or (not stat.S_ISLNK(info.st_mode) and info.st_mode & 0o022):
            raise PermissionError(f"Untrusted recovery directory: {lexical}")
        if not (stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)):
            raise PermissionError(f"Invalid recovery directory: {lexical}")
        if lexical == _ROOT:
            break
        if lexical.parent == lexical or _ROOT not in lexical.parents:
            raise PermissionError("Recovery path escapes its root")
        lexical = lexical.parent
    resolved = path.parent.resolve(strict=True)
    if resolved != root and root not in resolved.parents:
        raise PermissionError("Recovery symlink escapes its root")
    for parent in (resolved, *resolved.parents):
        info = parent.stat()
        if info.st_uid != _OWNER or info.st_mode & 0o022 or not stat.S_ISDIR(info.st_mode):
            raise PermissionError(f"Untrusted recovery directory: {parent}")
        if parent == root:
            break


def _read(path, limit, *, private=False):
    _parents(path)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as stream:
        info = os.fstat(stream.fileno())
        forbidden = 0o077 if private else 0o022
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != _OWNER
                or info.st_nlink != 1 or info.st_mode & forbidden):
            raise PermissionError(f"Untrusted recovery file: {path}")
        data = stream.read(limit + 1)
        if len(data) > limit:
            raise ValueError(f"Recovery file exceeds its limit: {path}")
        return data


def read_pending(path):
    """Do not follow a substituted journal, and never accept a writable copy."""
    return json.loads(_read(Path(path), 1024 * 1024, private=True))


def _mkdir(path, mode=0o755):
    if not path.exists():
        _mkdir(path.parent)
        _parents(path)
        path.mkdir(mode=mode)
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != _OWNER or info.st_mode & 0o022
            or mode == 0o700 and info.st_mode & 0o077):
        raise PermissionError(f"Untrusted recovery directory: {path}")
    _parents(path / "entry")


def _show(unit):
    data = ctl("show", unit, "-p", "FragmentPath", "-p", "DropInPaths", "-p", "LoadState")
    result = dict(line.split("=", 1) for line in data.splitlines() if "=" in line)
    if set(("FragmentPath", "DropInPaths", "LoadState")) - result.keys():
        raise RuntimeError(f"Could not inspect the effective {unit} definition")
    return result


def capture(units):
    """Call only after package provenance was checked, and before any shutdown."""
    if not units or set(units) - set(UNITS):
        raise ValueError("Only Debian OpenSSH can be captured for recovery")
    definitions = {}
    # A listening socket may start a service that was not active at capture time.
    for unit in ("ssh.service", *(["ssh.socket"] if "ssh.socket" in units else [])):
        info = _show(unit)
        fragment = info["FragmentPath"]
        if (fragment not in (f"/usr/lib/systemd/system/{unit}", f"/lib/systemd/system/{unit}")
                or info["DropInPaths"].strip() or info["LoadState"] != "loaded"):
            raise ValueError(f"{unit} changed before its recovery snapshot was captured")
        data = _read(_path(fragment), MAX_UNIT)
        if not data:
            raise ValueError(f"Empty OpenSSH definition: {unit}")
        definitions[unit] = {"fragment": fragment, "data": base64.b64encode(data).decode("ascii"),
                             "sha256": hashlib.sha256(data).hexdigest()}
    executables = {}
    for name in EXECUTABLES:
        path = _path(name)
        if name != "/usr/sbin/sshd" and not path.exists():
            continue
        data = _read(path, MAX_EXECUTABLE)
        if not path.stat().st_mode & 0o111:
            raise PermissionError(f"OpenSSH executable is not executable: {name}")
        executables[name] = hashlib.sha256(data).hexdigest()
    return {"schema": 1, "id": secrets.token_hex(16), "unit_files": definitions,
            "executables": executables}


def validate(plan, units):
    """Validate the entire stored plan before a single filesystem/service mutation."""
    if (not isinstance(plan, dict) or set(plan) != {"schema", "id", "unit_files", "executables"}
            or type(plan["schema"]) is not int or plan["schema"] != 1
            or not isinstance(plan["id"], str) or not re.fullmatch(r"[a-f0-9]{32}", plan["id"])):
        raise ValueError("Invalid OpenSSH recovery plan")
    definitions, executables = plan["unit_files"], plan["executables"]
    required = {"ssh.service", *units}
    if (not isinstance(definitions, dict) or set(definitions) != required
            or set(definitions) - set(UNITS) or not isinstance(executables, dict)
            or "/usr/sbin/sshd" not in executables or set(executables) - set(EXECUTABLES)):
        raise ValueError("Recovery plan contains missing or unrelated targets")
    result = {}
    for unit, item in definitions.items():
        if (not isinstance(item, dict) or set(item) != {"fragment", "data", "sha256"}
                or item["fragment"] not in (f"/usr/lib/systemd/system/{unit}", f"/lib/systemd/system/{unit}")
                or not isinstance(item["data"], str) or len(item["data"]) > MAX_UNIT * 2):
            raise ValueError("Invalid captured OpenSSH unit")
        try:
            data = base64.b64decode(item["data"], validate=True)
        except (ValueError, TypeError) as error:
            raise ValueError("Invalid captured OpenSSH unit encoding") from error
        if not data or len(data) > MAX_UNIT or hashlib.sha256(data).hexdigest() != item["sha256"]:
            raise ValueError("Captured OpenSSH unit checksum mismatch")
        result[unit] = data
    for digest in executables.values():
        if not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest):
            raise ValueError("Invalid captured OpenSSH executable digest")
    return result


def _verify_executables(plan):
    for name, digest in plan["executables"].items():
        path = _path(name)
        data = _read(path, MAX_EXECUTABLE)
        if hashlib.sha256(data).hexdigest() != digest or not path.stat().st_mode & 0o111:
            raise PermissionError(
                f"The OpenSSH executable {name} changed during handover. "
                "Recovery will not execute a different binary; inspect the concurrent package change from the console.")


def _allowed_fragment(unit, value):
    return value in {f"{directory}/{unit}" for directory in SEARCH_PATHS}


def _dropins(value, unit):
    result = []
    for name in value.split():
        path = Path(name)
        aliases = {unit + ".d", unit.rsplit(".", 1)[1] + ".d"}
        if unit == "ssh.service":
            aliases.add("sshd.service.d")
        if (not path.is_absolute() or path.parent.name not in aliases
                or str(path.parent.parent) not in SEARCH_PATHS
                or not re.fullmatch(r"[A-Za-z0-9_.-]+\.conf", path.name)):
            raise ValueError(f"Unrecognized OpenSSH drop-in path: {name}")
        result.append(name)
    return result


def _backup(path, plan):
    """Keep every replaced local definition; never delete an administrator's bytes."""
    if not path.exists() and not path.is_symlink():
        return
    _parents(path)
    info = path.lstat()
    if info.st_uid != _OWNER:
        raise PermissionError(f"Untrusted recovery conflict: {path}")
    if stat.S_ISLNK(info.st_mode):
        contents = {"symlink": os.readlink(path)}
    else:
        data = _read(path, MAX_UNIT)
        contents = {"data": base64.b64encode(data).decode("ascii"), "mode": stat.S_IMODE(info.st_mode)}
    contents["path"] = "/" + str(path.relative_to(_ROOT))
    encoded = json.dumps(contents, sort_keys=True).encode("utf-8")
    backup_dir = _path(str(STATE)) / "openssh-recovery" / plan["id"]
    _mkdir(backup_dir, 0o700)
    destination = backup_dir / (hashlib.sha256(encoded).hexdigest() + ".json")
    if destination.exists():
        if _read(destination, MAX_UNIT * 2, private=True) != encoded:
            raise ValueError("Recovery backup collision")
    else:
        write(destination, encoded, 0o600)


def _mask(unit, name, plan):
    destination = _path(f"/etc/systemd/system/{unit}.d/{name}")
    _mkdir(destination.parent)
    if destination.is_symlink() and os.readlink(destination) == "/dev/null":
        if destination.lstat().st_uid != _OWNER:
            raise PermissionError("Untrusted OpenSSH recovery mask")
        return
    _backup(destination, plan)
    temporary = destination.with_name("." + destination.name + ".hotstone-" + secrets.token_hex(8))
    try:
        os.symlink("/dev/null", temporary)
        os.replace(temporary, destination)
        fd = os.open(destination.parent, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        temporary.unlink(missing_ok=True)


def _disable_specific_dropin(name, unit, plan):
    path = _path(name)
    # A global service.d/socket.d file must not be changed for unrelated services.
    if path.parent.name in ("service.d", "socket.d"):
        _parents(path)
        info = path.lstat()
        if info.st_uid != _OWNER or (not stat.S_ISLNK(info.st_mode) and info.st_mode & 0o022):
            raise PermissionError(f"Untrusted global drop-in: {name}")
        return
    _backup(path, plan)
    if path.exists() or path.is_symlink():
        link = os.readlink(path) if path.is_symlink() else None
        data = None if link is not None else _read(path, MAX_UNIT)
        target = path.with_name(path.name + ".hotstone-backup-" + plan["id"])
        if target.exists() or target.is_symlink():
            same = (target.is_symlink() and target.lstat().st_uid == _OWNER and os.readlink(target) == link
                    if link is not None else not target.is_symlink() and _read(target, MAX_UNIT) == data)
            if not same:
                raise ValueError("A conflicting OpenSSH drop-in backup already exists")
            path.unlink()
        else:
            path.rename(target)
        fd = os.open(path.parent, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _replacement_target(unit, fragment):
    if _allowed_fragment(unit, fragment):
        return _path(fragment)
    # FragmentPath may report /dev/null or a symlink target outside the unit
    # directories. Replace the selected unit name, never that foreign target.
    for directory in SEARCH_PATHS:
        candidate = _path(f"{directory}/{unit}")
        if candidate.exists() or candidate.is_symlink():
            _parents(candidate)
            return candidate
    return _path(f"/etc/systemd/system/{unit}")


def prepare_restore(plan, units):
    """Re-establish captured definitions, never consulting dpkg during recovery."""
    expected = validate(plan, units)
    _verify_executables(plan)
    # Refresh the manager first so a newly written drop-in is not missed in cache.
    ctl("daemon-reload")
    inspections = {unit: _show(unit) for unit in expected}
    for unit, info in inspections.items():
        _dropins(info["DropInPaths"], unit)
    changed = False
    for unit, data in expected.items():
        info = inspections[unit]
        fragment = info["FragmentPath"]
        # A mask or missing fragment is restored at the normal administrator layer.
        target = _replacement_target(unit, fragment)
        same = False
        if target.exists() and not target.is_symlink():
            same = _read(target, MAX_UNIT) == data
        if not same:
            _mkdir(target.parent)
            _backup(target, plan)
            write(target, data, 0o644)
            changed = True
        for dropin in _dropins(info["DropInPaths"], unit):
            _disable_specific_dropin(dropin, unit, plan)
            _mask(unit, Path(dropin).name, plan)
            changed = True
    if changed:
        ctl("daemon-reload")
    # No foreign code may run even if a concurrent administrator keeps changing it.
    verify_current(plan, units)
    return {"plan": plan["id"], "definitions_restored": changed,
            "backup_directory": str(STATE / "openssh-recovery" / plan["id"]) if changed else None}


def verify_current(plan, units):
    """Cheap local safety check for confirmation; no package command or mutation."""
    expected = validate(plan, units)
    _verify_executables(plan)
    for unit, data in expected.items():
        info = _show(unit)
        if (info["LoadState"] != "loaded" or info["DropInPaths"].strip()
                or not _allowed_fragment(unit, info["FragmentPath"])
                or _read(_path(info["FragmentPath"]), MAX_UNIT) != data):
            raise ValueError(f"{unit} differs from the captured recovery plan")
