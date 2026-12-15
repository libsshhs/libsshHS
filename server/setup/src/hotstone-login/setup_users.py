"""Plan Linux login accounts and apply them only after the setup review.

Passwords exist only in ``AccountPlan`` and the chpasswd stdin buffer.  The
root-private journal contains account identities, never a password or hash.
Recovery deliberately keeps an account when ownership or home contents have
changed; it never uses ``userdel -r`` or recursive path deletion.
"""
from dataclasses import dataclass, field
import grp
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import shutil
import stat
import subprocess
import tempfile

from setup_i18n import tr


class AccountError(RuntimeError):
    """An account operation failed; any pending journal remains recoverable."""


@dataclass
class AccountPlan:
    name: str
    create: bool = False
    admin: bool = False
    password: str | None = field(default=None, repr=False, compare=False)


def _identity(account):
    return {"name": account.pw_name, "uid": account.pw_uid,
            "gid": account.pw_gid, "home": account.pw_dir,
            "shell": account.pw_shell, "gecos": account.pw_gecos}


class SystemBackend:
    """Small OS boundary, replaced by a stateful fake in the tests."""

    journal_owner = 0

    def effective_uid(self):
        return os.geteuid()

    def account(self, name):
        try:
            return pwd.getpwnam(name)
        except KeyError:
            return None

    def accounts(self):
        return pwd.getpwall()

    def group(self, name):
        try:
            return grp.getgrnam(name)
        except KeyError:
            return None

    def home(self, name):
        return Path("/home") / name

    def home_owner(self, account):
        return account.pw_uid

    def mail_paths(self, name):
        # useradd may create a mailbox when the administrator enabled it in
        # /etc/default/useradd. Do not silently leave or delete such data.
        directory = "/var/mail"
        try:
            for line in Path("/etc/login.defs").read_text().splitlines():
                fields = line.split("#", 1)[0].split()
                if len(fields) == 2 and fields[0] == "MAIL_DIR":
                    directory = fields[1]
        except OSError:
            pass
        path = Path(directory)
        return [path / name] if path.is_absolute() else [Path("/var/mail") / name]

    def executable(self, name):
        return shutil.which(name, path="/usr/sbin:/usr/bin:/sbin:/bin")

    def run(self, argv, *, input=None):
        executable = self.executable(argv[0])
        if not executable:
            raise AccountError(tr("Benötigtes Programm fehlt: ", "Required program is missing: ") + argv[0])
        try:
            result = subprocess.run([executable, *argv[1:]], input=input,
                                    capture_output=True, timeout=60, check=False,
                                    env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
        except (OSError, subprocess.SubprocessError):
            # Do not include an exception's subprocess buffers or input.
            raise AccountError(tr("Die Benutzerverwaltung konnte nicht abgeschlossen werden: ",
                                  "Account management could not be completed: ") + argv[0]) from None
        if result.returncode:
            raise AccountError(tr("Die Benutzerverwaltung meldete einen Fehler: ",
                                  "Account management reported an error: ") + argv[0]
                               + " (" + str(result.returncode) + ")")

    def has_processes(self, uid):
        """A process or an unreadable /proc entry makes deletion unsafe."""
        try:
            for entry in Path("/proc").iterdir():
                if not entry.name.isdigit():
                    continue
                try:
                    lines = (entry / "status").read_text().splitlines()
                except FileNotFoundError:
                    continue
                except OSError:
                    return True
                for line in lines:
                    if line.startswith("Uid:") and uid in map(int, line.split()[1:]):
                        return True
            return False
        except (OSError, ValueError):
            return True


def _backend(backend):
    return backend if backend is not None else SystemBackend()


def has_admin(name, *, backend=None):
    """Report membership of Debian's sudo group, without evaluating sudoers."""
    system = _backend(backend)
    account, group = system.account(name), system.group("sudo")
    return bool(account and group and (account.pw_gid == group.gr_gid or name in group.gr_mem))


def list_accounts(*, backend=None):
    system = _backend(backend)
    return [{"name": account.pw_name, "uid": account.pw_uid, "home": account.pw_dir,
             "admin": has_admin(account.pw_name, backend=system)}
            for account in sorted(system.accounts(), key=lambda item: item.pw_name)
            if 1000 <= account.pw_uid < 65534 and _login_account(account)]


def _login_account(account):
    return (account.pw_uid != 0 and Path(account.pw_shell).is_absolute()
            and Path(account.pw_shell).name not in ("false", "nologin")
            and Path(account.pw_dir).is_absolute())


def plan_existing(name, *, backend=None):
    system = _backend(backend)
    plan = AccountPlan(name, admin=has_admin(name, backend=system))
    validate_plan(plan, backend=system)
    return plan


def validate_plan(plan, *, backend=None):
    """Validate without writing files, changing users or running commands."""
    system = _backend(backend)
    if (not isinstance(plan, AccountPlan) or not isinstance(plan.name, str)
            or type(plan.create) is not bool or type(plan.admin) is not bool
            or not re.fullmatch(r"[a-zA-Z_][a-zA-Z_0-9.-]*[$]?", plan.name)
            or plan.name == "root" or len(plan.name) > 32):
        raise ValueError(tr("Wähle einen gültigen Benutzernamen ohne root-Rechte.",
                            "Choose a valid non-root username."))
    account = system.account(plan.name)
    if plan.create:
        if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", plan.name):
            raise ValueError(tr("Neue Namen: maximal 32 Kleinbuchstaben, Ziffern, _ oder -; keine Ziffer am Anfang.",
                                "New names: at most 32 lowercase letters, digits, _ or -; no leading digit."))
        if account is not None:
            raise ValueError(tr("Dieser Benutzer existiert bereits.", "This account already exists."))
        if system.group(plan.name) is not None:
            raise ValueError(tr("Eine Gruppe mit diesem Namen existiert bereits.",
                                "A group with this name already exists."))
        _safe_home_parent(system.home(plan.name), system)
        if os.path.lexists(system.home(plan.name)):
            raise ValueError(tr("Das neue Home-Verzeichnis ist bereits vorhanden. Wähle einen anderen Namen.",
                                "The new home directory already exists. Choose another name."))
        if any(os.path.lexists(path) for path in system.mail_paths(plan.name)):
            raise ValueError(tr("Für diesen Namen existiert bereits eine Mailbox. Wähle einen anderen Namen.",
                                "A mailbox for this name already exists. Choose another name."))
        if plan.admin and not plan.password:
            raise ValueError(tr("Für einen neuen Administrator ist ein Passwort mit mindestens 12 Zeichen erforderlich.",
                                "A new administrator requires a password of at least 12 characters."))
    elif account is None or not _login_account(account):
        raise ValueError(tr("Wähle einen vorhandenen Benutzer mit Login-Shell und einer UID ungleich 0.",
                            "Choose an existing account with a login shell and a nonzero UID."))
    elif plan.password is not None:
        raise ValueError(tr("Passwörter vorhandener Benutzer werden hier nicht geändert.",
                            "Existing account passwords are not changed here."))
    if plan.password is not None:
        if (not isinstance(plan.password, str) or not 12 <= len(plan.password) <= 4096
                or any(char in plan.password for char in "\r\n\0")):
            raise ValueError(tr("Das Passwort muss 12 bis 4096 Zeichen lang sein und darf keine Zeilenumbrüche enthalten.",
                                "The password must contain 12 to 4096 characters and no line breaks."))
        try:
            plan.password.encode("utf-8", errors="strict")
        except UnicodeError:
            raise ValueError(tr("Das Passwort enthält ungültige Zeichen.",
                                "The password contains invalid characters.")) from None
    if plan.admin and (system.group("sudo") is None or not system.executable("sudo")):
        raise ValueError(tr("Für Administratorrechte müssen sudo und die Gruppe sudo vorhanden sein.",
                            "Administrator access requires sudo and the sudo group."))
    required = {"useradd", "userdel"} if plan.create else set()
    if plan.password is not None:
        required.add("chpasswd")
    if plan.admin and not has_admin(plan.name, backend=system):
        required.update(("usermod", "gpasswd"))
    for command in sorted(required):
        if not system.executable(command):
            raise ValueError(tr("Benötigtes Programm fehlt: ", "Required program is missing: ") + command)


def _root(system):
    if system.effective_uid() != 0:
        raise PermissionError(tr("Benutzeränderungen benötigen root-Rechte.",
                                 "Account changes require root privileges."))


def _safe_home_parent(home, system):
    """The home base must already exist and must not be a symlink."""
    parent = Path(home).parent
    for path in (Path(home).parent, *Path(home).parent.parents):
        try:
            info = path.lstat()
        except OSError:
            raise ValueError(tr("Das übergeordnete Home-Verzeichnis ist nicht verfügbar.",
                                "The home parent directory is unavailable.")) from None
        sticky_ancestor = (path != parent and info.st_uid == 0
                           and bool(info.st_mode & stat.S_ISVTX))
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, system.journal_owner)
                or (info.st_mode & 0o022 and not sticky_ancestor)):
            raise ValueError(tr("Das Home-Verzeichnis benötigt einen sicheren, nicht verlinkten übergeordneten Pfad.",
                                "The home directory needs a trusted parent path without symlinks."))


def _safe_parent(path, system, *, create=False):
    """Reject linked or writable journal ancestors; allow root-owned /tmp."""
    path = Path(path)
    if not path.is_absolute():
        raise ValueError(tr("Das Benutzerjournal benötigt einen absoluten Pfad.",
                            "The account journal requires an absolute path."))
    if ".." in path.parts:
        raise ValueError(tr("Ungültiger Journalpfad.", "Invalid journal path."))
    for directory in reversed((path.parent, *path.parent.parents)):
        try:
            info = directory.lstat()
        except FileNotFoundError:
            if not create:
                raise
            directory.mkdir(mode=0o700)
            info = directory.lstat()
        sticky_ancestor = (directory != path.parent and info.st_uid == 0
                           and bool(info.st_mode & stat.S_ISVTX))
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, system.journal_owner)
                or (info.st_mode & 0o022 and not sticky_ancestor)):
            raise PermissionError(tr("Das Benutzerjournal benötigt ein sicheres, nicht verlinktes Verzeichnis.",
                                     "The account journal needs a trusted directory without symlinks."))
    return path


def _read_record(path, system):
    path = _safe_parent(path, system)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != system.journal_owner
                or info.st_mode & 0o077 or info.st_nlink != 1 or info.st_size > 4 * 1024 * 1024):
            raise PermissionError(tr("Das Benutzerjournal ist nicht ausreichend geschützt.",
                                     "The account journal is not sufficiently protected."))
        try:
            record = json.load(stream)
        except (ValueError, UnicodeError):
            raise AccountError(tr("Das Benutzerjournal ist beschädigt; eine manuelle Prüfung ist erforderlich.",
                                  "The account journal is damaged; manual review is required.")) from None
    if (not isinstance(record, dict) or record.get("version") != 1
            or not isinstance(record.get("name"), str)
            or not re.fullmatch(r"[a-zA-Z_][a-zA-Z_0-9.-]*[$]?", record["name"])
            or record["name"] == "root" or len(record["name"]) > 32
            or type(record.get("created")) is not bool
            or not isinstance(record.get("token"), str)
            or not re.fullmatch(r"[a-f0-9]{32}", record["token"])):
        raise AccountError(tr("Das Benutzerjournal ist ungültig; eine manuelle Prüfung ist erforderlich.",
                              "The account journal is invalid; manual review is required."))
    if record["created"] and record.get("home") != str(system.home(record["name"])):
        raise AccountError(tr("Das gespeicherte Home-Verzeichnis stimmt nicht mit dem Setup überein.",
                              "The recorded home directory does not match the setup."))
    return record


def _save_record(path, record, system):
    path = _safe_parent(path, system, create=True)
    exists = os.path.lexists(path)
    if exists:
        previous = _read_record(path, system)
        if previous["token"] != record["token"] or previous["name"] != record["name"]:
            raise AccountError(tr("Das Benutzerjournal gehört zu einem anderen Setup-Lauf.",
                                  "The account journal belongs to a different setup run."))
    data = json.dumps(record, ensure_ascii=True, sort_keys=True).encode("ascii")
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".accounts-", delete=False) as stream:
        temporary = Path(stream.name)
        try:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        except BaseException:
            temporary.unlink(missing_ok=True)
            raise
    try:
        if exists:
            os.replace(temporary, path)
        else:
            os.link(temporary, path)  # Atomic no-overwrite publication.
            temporary.unlink()
        _sync_directory(path.parent)
    finally:
        temporary.unlink(missing_ok=True)


def _sync_directory(path):
    fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _unlink_record(path):
    Path(path).unlink()
    _sync_directory(Path(path).parent)


def _metadata(info):
    return {"dev": info.st_dev, "ino": info.st_ino, "mode": info.st_mode,
            "uid": info.st_uid, "gid": info.st_gid}


def _home_manifest(path, owner):
    """Read an owned tree via directory descriptors, never following symlinks."""
    entries, budget = {}, [0]

    def visit(fd, relative):
        info = os.fstat(fd)
        if info.st_uid != owner or not stat.S_ISDIR(info.st_mode):
            raise AccountError("Home ownership changed")
        entries[relative] = _metadata(info)
        for name in sorted(os.listdir(fd)):
            if len(entries) >= 2048:
                raise AccountError("Home inventory limit exceeded")
            child = relative + "/" + name if relative else name
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if info.st_uid != owner:
                raise AccountError("Home contains files with a different owner")
            entry = _metadata(info)
            if stat.S_ISDIR(info.st_mode):
                other = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                try:
                    if _metadata(os.fstat(other)) != entry:
                        raise AccountError("Home changed during inventory")
                    visit(other, child)
                finally:
                    os.close(other)
            elif stat.S_ISREG(info.st_mode):
                if info.st_nlink != 1 or info.st_size > 16 * 1024 * 1024 - budget[0]:
                    raise AccountError("Home inventory is not safe to remove automatically")
                other = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
                try:
                    before = os.fstat(other)
                    if _metadata(before) != entry or before.st_nlink != 1:
                        raise AccountError("Home changed during inventory")
                    digest = hashlib.sha256()
                    amount = 0
                    while True:
                        block = os.read(other, min(65536, 16 * 1024 * 1024 - budget[0] + 1))
                        if not block:
                            break
                        amount += len(block)
                        budget[0] += len(block)
                        if budget[0] > 16 * 1024 * 1024:
                            raise AccountError("Home inventory limit exceeded")
                        digest.update(block)
                    after = os.fstat(other)
                    if (before.st_mtime_ns, before.st_ctime_ns, before.st_size) != (
                            after.st_mtime_ns, after.st_ctime_ns, after.st_size):
                        raise AccountError("Home changed during inventory")
                    entry.update(size=amount, sha256=digest.hexdigest())
                    entries[child] = entry
                finally:
                    os.close(other)
            elif stat.S_ISLNK(info.st_mode):
                entry["target"] = os.readlink(name, dir_fd=fd)
                entries[child] = entry
            else:
                raise AccountError("Home contains a special file")

    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        visit(fd, "")
    finally:
        os.close(fd)
    return entries


def _remove_manifest_home(path, manifest, owner):
    """Remove only the verified original files, by name under held dir fds."""
    if _home_manifest(path, owner) != manifest:
        raise AccountError("Home contents changed")
    parent = os.open(Path(path).parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    fd = None
    try:
        fd = os.open(Path(path).name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
        if _metadata(os.fstat(fd)) != manifest[""]:
            raise AccountError("Home identity changed")

        def remove(directory, relative):
            names = sorted(os.listdir(directory))
            expected = {key.rsplit("/", 1)[-1] for key in manifest if key and
                        (key.rsplit("/", 1)[0] if "/" in key else "") == relative}
            if set(names) != expected:
                raise AccountError("Home contents changed")
            for name in names:
                child = relative + "/" + name if relative else name
                original = manifest[child]
                info = os.stat(name, dir_fd=directory, follow_symlinks=False)
                if _metadata(info) != {key: original[key] for key in _metadata(info)}:
                    raise AccountError("Home contents changed")
                if stat.S_ISDIR(info.st_mode):
                    other = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
                    try:
                        if _metadata(os.fstat(other)) != _metadata(info):
                            raise AccountError("Home contents changed")
                        remove(other, child)
                    finally:
                        os.close(other)
                    os.rmdir(name, dir_fd=directory)
                else:
                    os.unlink(name, dir_fd=directory)

        remove(fd, "")
        current = os.stat(Path(path).name, dir_fd=parent, follow_symlinks=False)
        if _metadata(current) != manifest[""]:
            raise AccountError("Home identity changed")
        os.rmdir(Path(path).name, dir_fd=parent)
    finally:
        if fd is not None:
            os.close(fd)
        os.close(parent)


def _result(record, status="completed", **values):
    return {"status": status, "created": record["created"], "name": record["name"],
            "uid": record.get("uid"), "home": record.get("home"), **values}


def apply(plan, record_path, *, backend=None):
    """Apply an approved plan. On failure retain the journal for rollback()."""
    system = _backend(backend)
    try:
        _root(system)
        validate_plan(plan, backend=system)
        path = _safe_parent(record_path, system, create=True)
        if os.path.lexists(path):
            raise AccountError(tr("Eine Benutzeränderung wartet auf Wiederherstellung. Führe zuerst die Recovery aus.",
                                  "An account change is pending recovery. Run recovery first."))
        account = system.account(plan.name)
        group = system.group("sudo")
        record = {"version": 1, "token": secrets.token_hex(16), "name": plan.name,
                  "created": plan.create, "uid": account.pw_uid if account else None,
                  "home": account.pw_dir if account else str(system.home(plan.name)),
                  "identity": _identity(account) if account else None,
                  "sudo_before": has_admin(plan.name, backend=system),
                  "sudo_gid": group.gr_gid if group else None, "sudo_added": False,
                  "admin_requested": plan.admin, "phase": "planned", "manifest": None,
                  "mail_paths": [str(path) for path in system.mail_paths(plan.name)] if plan.create else []}
        _save_record(path, record, system)
        if plan.create:
            record["phase"] = "creating"
            _save_record(path, record, system)
            marker = "HotStone setup " + record["token"]
            system.run(["useradd", "--create-home", "--user-group", "--shell", "/bin/bash",
                        "--home-dir", record["home"], "--comment", marker,
                        "--groups", "", "-K", "HOME_MODE=0700", "--", plan.name])
            account = system.account(plan.name)
            if (account is None or account.pw_uid == 0 or account.pw_gecos != marker
                    or account.pw_dir != record["home"] or account.pw_shell != "/bin/bash"):
                raise AccountError(tr("Das neu angelegte Konto konnte nicht eindeutig verifiziert werden.",
                                      "The newly created account could not be uniquely verified."))
            record.update(uid=account.pw_uid, identity=_identity(account), phase="created")
            _save_record(path, record, system)
            try:
                record["manifest"] = _home_manifest(record["home"], system.home_owner(account))
            except (OSError, AccountError):
                raise AccountError(tr("Das neue Home-Verzeichnis konnte nicht sicher inventarisiert werden. Das Benutzerjournal bleibt zur Recovery erhalten.",
                                      "The new home could not be safely inventoried. The account journal remains for recovery.")) from None
            _save_record(path, record, system)
            if plan.password is not None:
                record["phase"] = "setting-password"
                _save_record(path, record, system)
                buffer = bytearray((plan.name + ":" + plan.password + "\n").encode("utf-8"))
                try:
                    system.run(["chpasswd"], input=buffer)
                finally:
                    buffer[:] = b"\0" * len(buffer)
                    plan.password = None
        if plan.admin and not record["sudo_before"]:
            record["phase"] = "adding-sudo"
            _save_record(path, record, system)
            system.run(["usermod", "--append", "--groups", "sudo", "--", plan.name])
            if not has_admin(plan.name, backend=system):
                raise AccountError(tr("Die sudo-Mitgliedschaft konnte nicht verifiziert werden.",
                                      "The sudo membership could not be verified."))
            record.update(sudo_added=True, phase="sudo-added")
            _save_record(path, record, system)
        record["phase"] = "applied"
        _save_record(path, record, system)
        return _result(record, admin=has_admin(plan.name, backend=system), operation="apply")
    finally:
        if isinstance(plan, AccountPlan):
            plan.password = None


def rollback(record_path, *, backend=None):
    """Undo only verified changes. Ambiguity produces manual_recovery."""
    system = _backend(backend)
    _root(system)
    path = Path(record_path)
    if not path.parent.exists():
        return {"status": "completed", "operation": "rollback", "created": False,
                "name": None, "uid": None, "home": None, "changed": False}
    record = _read_record(path, system)
    if record is None:
        return {"status": "completed", "operation": "rollback", "created": False,
                "name": None, "uid": None, "home": None, "changed": False}

    def retain(reason):
        record["recovery"] = reason
        _save_record(path, record, system)
        return _result(record, "manual_recovery", operation="rollback", retained=True,
                       reason=reason, journal=str(path))

    def residue():
        if system.group(record["name"]) is not None:
            return retain(tr("Die neue Benutzergruppe ist noch vorhanden. Sie bleibt zur manuellen Prüfung erhalten.",
                             "The new account's group still exists. It remains for manual review."))
        if any(os.path.lexists(mail) for mail in system.mail_paths(record["name"])):
            return retain(tr("Für das neue Konto ist noch eine Mailbox vorhanden. Sie bleibt zur manuellen Prüfung erhalten.",
                             "The new account still has a mailbox. It remains for manual review."))
        return None

    if record.get("phase") == "committed":
        return _result(record, "retained", operation="rollback", retained=True,
                       reason=tr("Die Installation wurde bereits abgeschlossen.",
                                 "The installation has already been committed."))
    account = system.account(record["name"])
    if account is None:
        if not record["created"]:
            return retain(tr("Das ursprüngliche Benutzerkonto fehlt; keine fremden Konten wurden verändert.",
                             "The original account is missing; no other accounts were changed."))
        if os.path.lexists(record["home"]):
            if record.get("phase") == "account-deleted" and record.get("manifest"):
                try:
                    _remove_manifest_home(record["home"], record["manifest"], record["manifest"][""]["uid"])
                except (OSError, KeyError, TypeError, AccountError):
                    return retain(tr("Das Konto ist entfernt; das Home-Verzeichnis bleibt zur manuellen Prüfung erhalten.",
                                     "The account is removed; its home remains for manual review."))
            else:
                return retain(tr("Das Konto fehlt, aber das Home-Verzeichnis ist vorhanden. Es bleibt erhalten.",
                                 "The account is missing but its home exists. The home is retained."))
        remaining = residue()
        if remaining:
            return remaining
        _unlink_record(path)
        return _result(record, operation="rollback", account_removed=True, home_removed=True)
    if record.get("identity") != _identity(account) or account.pw_uid == 0:
        return retain(tr("Die Identität des Kontos ist verändert oder unvollständig dokumentiert. Das Konto bleibt erhalten.",
                         "The account identity changed or was not completely recorded. The account is retained."))
    if record["created"] and account.pw_gecos != "HotStone setup " + record["token"]:
        return retain(tr("Die Zuordnung des Kontos zum Setup ist nicht mehr eindeutig. Das Konto bleibt erhalten.",
                         "The account can no longer be uniquely attributed to this setup. It is retained."))
    if record.get("phase") == "adding-sudo" and not record.get("sudo_added"):
        if has_admin(record["name"], backend=system):
            return retain(tr("Eine unterbrochene sudo-Änderung ist mehrdeutig. Die Mitgliedschaft bleibt erhalten.",
                             "An interrupted sudo change is ambiguous. Membership is retained."))
    if record.get("sudo_added"):
        group = system.group("sudo")
        if group is None or group.gr_gid != record.get("sudo_gid"):
            return retain(tr("Die sudo-Gruppe wurde verändert; eine manuelle Prüfung ist erforderlich.",
                             "The sudo group changed; manual review is required."))
        if account.pw_gid == group.gr_gid:
            return retain(tr("sudo ist inzwischen die primäre Gruppe; eine manuelle Prüfung ist erforderlich.",
                             "sudo is now the primary group; manual review is required."))
        if has_admin(record["name"], backend=system):
            try:
                system.run(["gpasswd", "--delete", record["name"], "sudo"])
            except AccountError:
                return retain(tr("Die hinzugefügte sudo-Mitgliedschaft konnte nicht entfernt werden.",
                                 "The added sudo membership could not be removed."))
            if has_admin(record["name"], backend=system):
                return retain(tr("Die sudo-Mitgliedschaft ist weiterhin aktiv.",
                                 "The sudo membership is still active."))
        record["sudo_added"] = False
        _save_record(path, record, system)
    if record["created"]:
        try:
            _safe_home_parent(record["home"], system)
        except (OSError, ValueError):
            return retain(tr("Der übergeordnete Home-Pfad ist nicht mehr sicher. Konto und Home bleiben erhalten.",
                             "The home parent path is no longer trusted. Account and home are retained."))
        if system.has_processes(account.pw_uid):
            return retain(tr("Das Konto hat aktive Prozesse oder Sitzungen. Konto und Home bleiben erhalten.",
                             "The account has active processes or sessions. Account and home are retained."))
        try:
            current = _home_manifest(record["home"], system.home_owner(account))
        except (OSError, AccountError):
            return retain(tr("Das Home-Verzeichnis konnte nicht sicher geprüft werden. Konto und Home bleiben erhalten.",
                             "The home could not be safely checked. Account and home are retained."))
        if not record.get("manifest") or current != record["manifest"]:
            return retain(tr("Das Home-Verzeichnis enthält geänderte oder neue Daten. Konto und Daten bleiben erhalten.",
                             "The home contains changed or new data. Account and data are retained."))
        record["phase"] = "deleting-account"
        _save_record(path, record, system)
        fresh = system.account(record["name"])
        if fresh is None or _identity(fresh) != record["identity"] or system.has_processes(account.pw_uid):
            return retain(tr("Konto oder Sitzungen haben sich während der Recovery geändert. Das Konto bleibt erhalten.",
                             "The account or sessions changed during recovery. The account is retained."))
        try:
            system.run(["userdel", "--", record["name"]])
        except AccountError:
            return retain(tr("Das angelegte Konto konnte nicht entfernt werden. Die Recovery bleibt offen.",
                             "The created account could not be removed. Recovery remains pending."))
        if system.account(record["name"]) is not None:
            return retain(tr("Das Konto ist weiterhin vorhanden. Die Recovery bleibt offen.",
                             "The account still exists. Recovery remains pending."))
        record["phase"] = "account-deleted"
        _save_record(path, record, system)
        try:
            _remove_manifest_home(record["home"], record["manifest"], system.home_owner(account))
        except (OSError, AccountError):
            return retain(tr("Das Konto ist entfernt; das Home-Verzeichnis bleibt zur manuellen Prüfung erhalten.",
                             "The account is removed; its home remains for manual review."))
        remaining = residue()
        if remaining:
            return remaining
    _unlink_record(path)
    return _result(record, operation="rollback", account_removed=record["created"],
                   home_removed=record["created"], sudo_restored=True)


def finish(record_path, *, backend=None):
    """Commit after service activation, returning a nonsecret audit result."""
    system = _backend(backend)
    _root(system)
    record = _read_record(record_path, system)
    if record is None:
        return {"status": "completed", "operation": "finish", "created": False,
                "name": None, "uid": None, "home": None, "changed": False}
    if record.get("phase") not in ("applied", "committed"):
        raise AccountError(tr("Die Benutzeränderung ist nicht vollständig angewendet; zuerst Recovery ausführen.",
                              "The account change is incomplete; run recovery first."))
    account = system.account(record["name"])
    if account is None or _identity(account) != record.get("identity"):
        raise AccountError(tr("Die Identität des Kontos hat sich geändert. Das Journal bleibt erhalten.",
                              "The account identity changed. The journal is retained."))
    record["phase"] = "committed"
    _save_record(record_path, record, system)
    result = _result(record, operation="finish", admin=has_admin(record["name"], backend=system))
    _unlink_record(record_path)
    return result
