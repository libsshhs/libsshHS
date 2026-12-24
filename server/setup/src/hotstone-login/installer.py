"""Install or reconfigure the Debian HotStone login service after a real SSH self-test."""
import argparse
from base64 import b64encode, b64decode
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import pwd
import shutil
import signal
import stat
import subprocess as sp
import sys
import sysconfig
import tempfile
import termios

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from setup_config import ACTIVE, BANNER, CONFIG, SOCKET, STATE, UNITS, Settings, effective_settings, connection_limits
from setup_system import ctl, lock, restore_unit, save, unit_state, write
import setup_switch
import setup_finish
from setup_wizard import access_guard, handover_ready, available, defaults, dialog, language_step, switch_blockers
from setup_ui import Console, Navigation
from setup_i18n import tr, get_language, set_language
from setup_runtime import Execution, Cancelled, active, set_execution, run
from setup_detection import detect_ssh
import setup_users
import server_keys
import setup_service
import setup_production_probe
import setup_recovery_package
from setup_guidance import login_test

NATIVE = "libsshhs-server1"
APP = "hotstone-login"
APP_DIR = Path("/usr/lib/hotstone-login")
DSO = Path("usr/lib") / sysconfig.get_config_var("MULTIARCH") / "libsshhs_server.so.1"
RECORD = STATE / "installation-pending.json"
ACCOUNT_RECORD = STATE / "account-pending.json"
ACTIVE_BANNER = STATE / "active-banner.txt"
ACCOUNT_UNIT = UNITS / "hotstone-login@.service.d/account.conf"
BROKER_UNIT = UNITS / "hotstone-login.service.d/account.conf"
LISTEN_UNIT = UNITS / "hotstone-login.socket.d/listen.conf"
NATIVE_RECOVERY_OWNER = 0
NATIVE_MARKER_BYTES = b'libsshhs-server1 HotStone native package configuration is incomplete\n'
# Only these immutable pre-guard packages need this recovery exception. A
# future guarded package clears its own marker only after successful postinst.
LEGACY_NATIVE_RECOVERY = {
    '0.12.0~beta.3-1': (
        'fc0be1155a9636a6c39e0cf6af84088591ab4882b71760ad7f32bbbeb290d2d8',
        '4b8b4890c35a77c2e63727dd7e23965216898b60dcb32ac8d6a7fac76c88e99a'),
    '0.12.0~beta.3+hotstone.1-1': (
        '00a50f401d689f7fdadea95f2b950985efe76812efbd90e0924659d2bb520a67',
        '778b6dbbff82fe2f34f8136260c6c2f672ed67b62d2510ce688e874b520936d1'),
}
FILES = (CONFIG, BANNER, ACTIVE, ACTIVE_BANNER, ACCOUNT_UNIT, BROKER_UNIT, LISTEN_UNIT, setup_switch.REQUEST,
         server_keys.HOST_KEY, server_keys.HOST_PUBLIC, server_keys.LOGIN_PUBLIC, server_keys.LOGIN_BINDING)


def transition_plan(changes):
    service, socket_state = unit_state(setup_service.SERVICE), unit_state(SOCKET)
    managed = setup_service.managed_status() if service['active'] else None
    mode = ('reload' if managed and not changes else
            'replace' if service['active'] or socket_state['active'] else 'start')
    if mode == 'replace':
        # A legacy listener or changed program code cannot be reloaded safely.
        # Reject before accounts, packages, keys or service state are changed.
        setup_recovery_package.require_independent_access(action='migration' if not managed else 'package update')
    return {'mode': mode, 'service': service, 'socket': socket_state, 'managed': managed}


def package_status(name):
    p = run(["dpkg-query", "-W", "-f=${db:Status-Status} ${Version}", name], capture_output=True, text=True)
    return p.stdout.split(" ", 1) if p.returncode == 0 else ("not-installed", "")


def version_in_deb(path, name):
    fields = sp.check_output(["dpkg-deb", "--show", "--showformat=${Package} ${Version} ${Architecture}", path],
                             text=True).split()
    if len(fields) != 3 or fields[0] != name or fields[2] != "amd64":
        raise ValueError(tr(f"Unerwartetes Debian-Paket für {name}: {path}", f"Unexpected Debian package for {name}: {path}"))
    return fields[1]


def package(bundle, name):
    matches = list(bundle.glob(f"{name}_*_amd64.deb"))
    if len(matches) != 1:
        raise ValueError(tr(f"Im Archiv muss genau ein Paket {name} vorhanden sein.", f"Expected exactly one {name} package in the archive."))
    return matches[0]


def prepare_packages(bundle, stage):
    if not bundle:
        return []
    change = []
    for name in (NATIVE, APP):
        deb = package(bundle, name)
        new = version_in_deb(deb, name)
        package_state, old = package_status(name)
        if package_state in ("not-installed", "config-files"):
            old = ""
        elif package_state != "installed":
            raise ValueError(tr(f"{name} hat den dpkg-Zustand {package_state}. Zuerst die ausstehende Debian-Paketaktion abschließen.", f"{name} has dpkg state {package_state}. Finish the pending Debian package operation first."))
        if old == new:
            continue
        if old and run(["dpkg", "--compare-versions", old, "gt", new]).returncode == 0:
            raise ValueError(tr(f"Das installierte Paket {name} {old} ist neuer als {new}.", f"Installed {name} {old} is newer than {new}."))
        if old:
            filename = f"{name}_{old}_amd64.deb"
            previous = next((p for p in (bundle / "rollback" / filename, Path("/var/cache/apt/archives") / filename)
                             if p.is_file()), None)
            if previous is None:
                run(["apt-get", "download", f"{name}={old}"], cwd=stage, check=True)
                previous = stage / filename
            if version_in_deb(previous, name) != old:
                raise ValueError(tr(f"Das Wiederherstellungspaket für {name} muss Version {old} enthalten.", f"The rollback package for {name} must contain version {old}."))
            shutil.copyfile(previous, stage / (name + ".previous.deb"))
        change.append((name, old))
    return change


def as_user(account, script, args, data=None, capture=False, cancellable=False):
    return run([sys.executable, "-I", "-B", HERE / script, *args], input=data,
                  **({"stdin": sp.DEVNULL} if data is None else {}), start_new_session=True,
                  stdout=sp.PIPE if capture else None,
                  user=account.pw_uid, group=account.pw_gid, extra_groups=os.getgrouplist(account.pw_name, account.pw_gid),
                  cwd=account.pw_dir, env={"PATH": "/usr/bin:/bin", "HOME": account.pw_dir, "LANG": "C.UTF-8",
                                           "USER": account.pw_name, "LOGNAME": account.pw_name}, check=True, timeout=100, cancellable=cancellable)


def keys(action, account, work, settings, source=""):
    return as_user(account, "setup_account.py", [action, work, settings.authorized_key],
                   (str(source) + "\n").encode(), True).stdout


def snapshot(path):
    if path.is_symlink():
        raise ValueError(tr(f"Ein verwalteter Pfad ist ein symbolischer Link: {path}", f"A managed path is a symbolic link: {path}"))
    return [b64encode(path.read_bytes()).decode(), path.stat().st_mode & 0o777] if path.exists() else None


def account_identity(account):
    return {"name": account.pw_name, "uid": account.pw_uid, "gid": account.pw_gid,
            "home": account.pw_dir, "shell": account.pw_shell, "gecos": account.pw_gecos}


def _native_recovery_bytes(path, *, limit, private=False):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != NATIVE_RECOVERY_OWNER
                or info.st_nlink != 1 or info.st_mode & (0o077 if private else 0o022)
                or info.st_size > limit):
            raise PermissionError('Untrusted native package recovery file: ' + str(path))
        data = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
        if (len(data) > limit or (info.st_size, info.st_mtime_ns, info.st_ctime_ns)
                != (after.st_size, after.st_mtime_ns, after.st_ctime_ns)):
            raise RuntimeError('Native package recovery file changed during verification')
        return data


def complete_native_rollback(previous, stage):
    """Clear only a proved installer rollback to a pinned pre-guard runtime.

    Direct downgrades and failed package configuration retain their barrier.
    Package/version/DSO evidence is checked before a guarded listener may start.
    The installation journal remains until the wider service recovery succeeds.
    """
    marker = RECORD.parent / 'native-package-changing'
    try:
        marker_info = marker.lstat()
    except FileNotFoundError:
        return False
    version = previous.get(NATIVE)
    if not version:
        return False
    if version not in LEGACY_NATIVE_RECOVERY:
        raise RuntimeError('Native package transition remains incomplete; configure the recorded native package before restarting HotStone')
    for path in (RECORD.parent, stage):
        info = path.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != NATIVE_RECOVERY_OWNER
                or info.st_mode & 0o022):
            raise PermissionError('Untrusted native rollback state directory')
    if (not stage.is_absolute() or stage.parent != RECORD.parent.parent
            or not stage.name.startswith('hotstone-setup-')):
        raise ValueError('Native rollback staging does not belong to this installation')
    if _native_recovery_bytes(marker, limit=1024, private=True) != NATIVE_MARKER_BYTES:
        raise PermissionError('Unknown native transition marker retained for inspection')
    journal = json.loads(_native_recovery_bytes(RECORD, limit=1024 * 1024, private=True))
    recorded = journal.get('packages') if isinstance(journal, dict) else None
    if (not isinstance(recorded, list) or journal.get('schema') not in (2, 3)
            or journal.get('stage') != str(stage)
            or [entry for entry in recorded if isinstance(entry, list) and len(entry) == 2
                and entry[0] == NATIVE] != [[NATIVE, version]]):
        raise ValueError('Native rollback is not recorded by this installation journal')
    archive = stage / (NATIVE + '.previous.deb')
    archive_sha, dso_sha = LEGACY_NATIVE_RECOVERY[version]
    if hashlib.sha256(_native_recovery_bytes(archive, limit=4 * 1024 * 1024)).hexdigest() != archive_sha:
        raise ValueError('Native rollback archive is not the pinned recorded package')
    if version_in_deb(archive, NATIVE) != version or tuple(package_status(NATIVE)) != ('installed', version):
        raise RuntimeError('The recorded native rollback package is not fully configured')
    if hashlib.sha256(_native_recovery_bytes(Path('/') / DSO, limit=16 * 1024 * 1024)).hexdigest() != dso_sha:
        raise ValueError('Restored native runtime does not match the recorded rollback package')
    current = marker.lstat()
    if (marker_info.st_dev, marker_info.st_ino, marker_info.st_mtime_ns, marker_info.st_ctime_ns) != (
            current.st_dev, current.st_ino, current.st_mtime_ns, current.st_ctime_ns):
        raise RuntimeError('Native transition marker changed during recovery verification')
    marker.unlink()
    directory = os.open(RECORD.parent, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    return True


def _recover(*, current_transaction=False):
    record = json.loads(RECORD.read_text())
    stage = Path(record["stage"])
    if record.get("phase") == "committed":
        setup_users.finish(ACCOUNT_RECORD)
        RECORD.unlink()
        shutil.rmtree(stage, ignore_errors=True)
        emit(tr("Abgeschlossene Installation bestätigt; Recovery-Dateien bereinigt.",
                "Committed installation confirmed; recovery files cleaned up."))
        return
    settings = Settings.load(stage / "candidate.toml")
    account = pwd.getpwnam(settings.user)
    if record.get("account") != account_identity(account):
        raise RuntimeError(tr("Die ursprüngliche Benutzeridentität ist verändert oder im alten Journal nicht vollständig belegt. Schlüssel-Recovery gestoppt; Konto und Journal bleiben zur Prüfung erhalten.",
                              "The original account identity changed or was not completely recorded by the old journal. Key recovery stopped; the account and journal are retained for review."))
    mode = record.get('mode')
    if mode not in (None, 'reload', 'replace', 'start'):
        raise ValueError('Invalid listener recovery mode')
    if mode == 'reload' and record['packages']:
        raise ValueError('A reload journal cannot include package replacement')
    now = unit_state(SOCKET)
    if mode in ('replace', 'start'):
        if unit_state(setup_service.SERVICE)['active']:
            if not current_transaction:
                setup_recovery_package.require_independent_access(action='recovery')
            ctl('stop', setup_service.SERVICE)
        if now['active']:
            ctl('stop', SOCKET)
    elif mode is None and now['active'] and record['rebind']:
        if not current_transaction:
            setup_recovery_package.require_independent_access(action='recovery')
        ctl('stop', setup_service.SERVICE, check=False)
        ctl('stop', SOCKET)
    if record['socket']['enabled'] != now['enabled'] and now['enabled'] == 'enabled':
        ctl('disable', SOCKET)
    keys("restore", account, stage / "user", settings)
    # Validate all rollback material before changing the package set. In
    # particular, Preview 2's app requires the exact matching native version.
    # dpkg must unpack the old pair together before configuring either package.
    previous = {}
    if not isinstance(record["packages"], list):
        raise ValueError("Invalid package recovery journal")
    for entry in record["packages"]:
        if (not isinstance(entry, list) or len(entry) != 2 or entry[0] not in (NATIVE, APP)
                or not isinstance(entry[1], str) or entry[0] in previous):
            raise ValueError("Invalid package recovery journal")
        previous[entry[0]] = entry[1]
    rollback_packages = []
    for name in (NATIVE, APP):
        if previous.get(name):
            deb = stage / (name + ".previous.deb")
            if version_in_deb(deb, name) != previous[name]:
                raise ValueError(tr(f"Das Wiederherstellungspaket für {name} muss Version {previous[name]} enthalten.",
                                    f"The rollback package for {name} must contain version {previous[name]}."))
            rollback_packages.append(deb)
    # Remove additions before downgrading their dependencies. Both-fresh installs
    # therefore remove APP before NATIVE; no package absent from the journal is
    # touched. Keep using dpkg's dependency checks and the ancestor-owned lock.
    for name in (APP, NATIVE):
        if name in previous and not previous[name] and package_status(name)[0] not in ("not-installed", "config-files"):
            run(["dpkg", "--remove", name], check=True)
    if rollback_packages:
        run(["dpkg", "-i", *rollback_packages], check=True)
    for path in FILES:
        # A Preview 2 journal did not own the new root identity or broker
        # drop-in. Never delete or overwrite a path absent from that journal.
        if str(path) not in record["files"]:
            continue
        before = record["files"][str(path)]
        if before is None:
            path.unlink(missing_ok=True)
        else:
            write(path, b64decode(before[0]), before[1])
    # Older native packages have no postinst that knows this new barrier.
    # Clear it only after exact package/DSO recovery, before a guarded service
    # must start. Incomplete overall recovery still keeps RECORD and staging.
    complete_native_rollback(previous, stage)
    ctl("daemon-reload")
    if mode == 'reload':
        restored = Settings.load(ACTIVE)
        if unit_state(setup_service.SERVICE)['active']:
            setup_service.reload(restored)
        else:
            setup_service.start(restored)
        restore_unit(setup_service.SERVICE, record['service'])
    else:
        restore_unit(SOCKET, record['socket'])
        if mode is not None:
            restore_unit(setup_service.SERVICE, record['service'])
    if APP in previous:
        # A failed new postinst leaves this durable guard behind. Older app
        # versions do not know it, so clear it only after packages, config and
        # listener have all returned successfully. Failed recovery retains it.
        (RECORD.parent / "package-changing").unlink(missing_ok=True)
    RECORD.unlink()
    shutil.rmtree(stage)
    emit(tr("Vorherige HotStone-Pakete, Schlüssel, Konfiguration und Dienstzustände wiederhergestellt.",
            "Previous HotStone packages, keys, configuration and listener state restored."))


def activate(stage, settings, banner, takeover, bundle, client_pin):
    work = stage / "user"
    account = settings.validate()
    changes = prepare_packages(bundle, stage)
    access_guard(settings)
    if takeover:
        require_supported_handover()
        handover_ready(settings)
    transition = transition_plan(changes)
    before = transition['socket']
    mode = transition['mode']
    save(RECORD, {"schema": 3, "account": account_identity(account), "stage": str(stage),
                  "socket": before, "service": transition['service'], "mode": mode,
                  "packages": changes, "rebind": mode != 'reload',
                  "files": {str(path): snapshot(path) for path in FILES}})
    phase(tr("Pakete und Einstellungen anwenden", "Apply packages and settings"),
          tr("Der vorherige Zustand ist zur Wiederherstellung gesichert.",
             "The previous state has been saved for recovery."))
    try:
        if mode == 'replace':
            ctl("stop", setup_service.SERVICE)
            if before['active']:
                ctl("stop", SOCKET)
        if before['enabled'] in ('enabled', 'enabled-runtime'):
            ctl("disable", *(['--runtime'] if before['enabled'] == 'enabled-runtime' else []), SOCKET)
        if changes:
            run(["dpkg", "-i", *(package(bundle, name) for name, _ in changes)], check=True)
        phase(tr("Produktive Anmeldung prüfen", "Test the production login path"),
              tr("Temporärer lokaler Test mit Broker, Prozesssandbox, PAM und Linux-Sitzung.",
                 "Temporary local check with broker, process sandbox, PAM and Linux session."))
        setup_production_probe.check(stage, settings, Path('/') / DSO, as_user)
        keys("commit", account, work, settings)
        server_keys.commit(stage, (stage / "candidate-login.pub").read_bytes(), user=account.pw_name)
        if not BANNER.exists():
            write(BANNER, (HERE / "login_banner.txt").read_bytes())
        if banner:
            write(ACTIVE_BANNER, banner)
        write(CONFIG, settings.dump())
        write(ACTIVE, replace(settings, banner=str(ACTIVE_BANNER) if settings.banner else "").dump(), 0o600)
        from listener_config import endpoint
        listen = endpoint(settings.address, settings.port)
        # Preview4 owns and reloads its listener in the same supervisor. Old
        # managed socket/account drop-ins are removed only inside this journal.
        LISTEN_UNIT.unlink(missing_ok=True)
        ACCOUNT_UNIT.unlink(missing_ok=True)
        write(BROKER_UNIT, (f"# Managed by HotStone setup\n[Service]\nExecStart=\n"
                            f"ExecStart=/usr/bin/python3 -I -B {APP_DIR}/login_server.py --managed-listener --settings {ACTIVE}\n").encode())
        ctl("daemon-reload")
        phase(tr("HotStone aktivieren", "Activate HotStone"),
              tr("Lauschadresse: ", "Listener: ") + listen)
        if mode == 'reload':
            setup_service.reload(settings)
        else:
            setup_service.start(settings)
        # A production-path temporary login already succeeded. Independently
        # prove that the public listener exposes the selected host identity and
        # rejects the disposable test key; never authorize that key publicly.
        phase(tr("Aktiven Hostschlüssel und Fremdschlüssel prüfen",
                 "Check the live host key and reject the temporary key"))
        as_user(account, "setup_probe.py", ["--live", work, stage / "candidate.toml"],
                data=server_keys.HOST_PUBLIC.read_bytes())
        ctl("enable" if settings.autostart else "disable", setup_service.SERVICE)
        if takeover:
            try:
                handover_ready(settings)
            except ValueError as error:
                emit(tr("OpenSSH-Wechsel nicht vorbereitet: ", "OpenSSH handover was not prepared: ") + str(error))
                takeover = False
        if takeover:
            save(setup_switch.REQUEST, {**setup_switch.stamp(), "client": client_pin})
        else:
            setup_switch.REQUEST.unlink(missing_ok=True)
        # Commit decision is durable before account journal cleanup. Recovery
        # must never delete a login account already serving the live endpoint.
        record = json.loads(RECORD.read_text())
        record["phase"] = "committed"
        save(RECORD, record)
        setup_users.finish(ACCOUNT_RECORD)
        RECORD.unlink()
        return takeover
    except BaseException:
        try:
            emit(tr("Aktivierung unterbrochen. Der gespeicherte Zustand wird geprüft und wiederhergestellt.",
                    "Activation interrupted. Checking and restoring the saved state."))
        finally:
            # The caller and its guarded transition are still the same live
            # transaction. A later CLI --recover must prove access again.
            recover(current_transaction=True)
        raise


def inspect_key(account, settings, source):
    return json.loads(keys("inspect", account, Path(account.pw_dir), settings, source))


def validate_banner(settings, path):
    if path == str(BANNER) and not BANNER.exists():
        path = HERE / "login_banner.txt"
    try:
        keys("banner", settings.validate(), Path("/"), settings, path)
        return True
    except sp.CalledProcessError:
        return False


def emit(message, *, error=False):
    execution = active()
    if execution:
        execution.log(message)
    if not execution or not execution.ui:
        try:
            print(message, file=sys.stderr if error else sys.stdout, flush=True)
        except (OSError, UnicodeError):
            if execution:
                execution.lose_terminal()


def phase(title, detail="", *, recovery=False):
    execution = active()
    emit(title + (" | " + detail if detail else ""))
    if execution and execution.ui:
        try:
            if recovery:
                lines = [tr("1. Wiederherstellung läuft. Fenster A offen lassen.",
                            "1. Keep Window A open while setup restores the previous state."), detail]
            else:
                history = getattr(execution, "steps_seen", [])
                lines = [tr("1. Dieses Fenster während der Prüfung geöffnet lassen.",
                            "1. WAIT in A while setup runs. Leave B open. No typing is needed."), ""]
                lines += ["[OK]       " + item for item in history]
                lines += ["[RUNNING]  " + title, detail]
                execution.steps_seen = history + [title]
                if title in ("Test the production login path", "Produktive Anmeldung prüfen"):
                    lines += [tr("   PAM und logind müssen eine eigene Linux-Sitzung öffnen.",
                                 "   PAM and logind must open a separate Linux session."),
                              tr("   Danach folgen Befehle, Terminal, Banner und SFTP-Richtlinie.",
                                 "   Setup checks commands, a terminal, the banner and SFTP policy.")]
                lines += ["", tr("2. F3 zeigt das Protokoll. Esc fordert einen sicheren Abbruch an.",
                                 "2. Press F3 for the log. Esc requests a stop at a safe point.")]
            execution.ui.progress(6, title, lines, allow_cancel=not recovery)
        except (OSError, EOFError, UnicodeError, termios.error):
            execution.lose_terminal()
    if execution and not recovery:
        execution.checkpoint()


def close_ui(ui):
    if ui is None:
        return
    execution = active()
    try:
        ui.close()
    except (OSError, EOFError, UnicodeError, termios.error):
        if execution:
            execution.lose_terminal()
    finally:
        if execution and execution.ui is ui:
            execution.ui = None


def require_supported_handover():
    issues = switch_blockers(detect_ssh())
    if issues:
        raise ValueError(tr("OpenSSH-Wechsel gesperrt. ", "Automatic handover is unavailable. ") + " ".join(issues))


def recover(*, current_transaction=False):
    from contextlib import nullcontext
    execution = active()
    with execution.recovery() if execution else nullcontext():
        try:
            phase(tr("Vorherigen Zustand wiederherstellen", "Restore previous state"), recovery=True)
        except (OSError, EOFError, UnicodeError, termios.error):
            if execution:
                execution.lose_terminal()
        if current_transaction:
            _recover(current_transaction=True)
        else:
            _recover()


def recover_all():
    """Restore services/keys before touching an account needed for restoration."""
    from contextlib import nullcontext
    execution = active()
    with execution.recovery() if execution else nullcontext():
        if RECORD.exists():
            recover()
        if ACCOUNT_RECORD.exists():
            result = setup_users.rollback(ACCOUNT_RECORD)
            if active():
                active().account_rollback = result
            emit(json.dumps(result, ensure_ascii=False))
            if result["status"] == "manual_recovery":
                raise RuntimeError(tr("Eine Benutzeränderung benötigt eine manuelle Prüfung: ",
                                      "An account change needs manual review: ") + result.get("reason", "") +
                                   "\n" + str(ACCOUNT_RECORD))
            if result["status"] == "retained":
                setup_users.finish(ACCOUNT_RECORD)


def run_candidate(args, settings, source, takeover, comparison, plan=None, check_only=False):
    """Apply an already approved draft, preserving a recoverable commit point."""
    if active():
        active().phase = "changes"
    settings.validate(require_account=not (plan and plan.create))
    limited = effective_settings(settings)
    if limited != settings:
        emit(tr("Verbindungsgrenzen werden an das geprüfte Speicherbudget angepasst: ",
                "Connection limits are adjusted to the reviewed memory budget: ") + str(connection_limits(limited)))
        settings = limited
    access_guard(settings)
    available(settings.address, settings.port)
    # The saved policy is retained when OpenSSH is already off. Reapplying a
    # banner or port must not try to initiate a second, unnecessary handover.
    if takeover:
        from setup_wizard import openssh_state
        if not any(value['active'] or value['enabled'] in ('enabled', 'enabled-runtime')
                   for value in openssh_state().values()):
            takeover = False
    if check_only and plan and (plan.create or plan.admin != setup_users.has_admin(plan.name)):
        raise ValueError(tr("Eine reine Prüfung darf keine Benutzer oder Rechte anlegen.",
                            "A test-only run cannot create users or permissions."))
    stage = Path(tempfile.mkdtemp(prefix="hotstone-setup-", dir="/run" if check_only else STATE.parent))
    stage.chmod(0o711)
    committed = False
    try:
        if takeover and not check_only:
            require_supported_handover()
        # Verify available package versions/rollback material before creating users.
        phase(tr("Pakete und Wiederherstellung prüfen", "Check packages and recovery"))
        changes = prepare_packages(args.bundle, stage) if args.bundle else []
        if not check_only:
            transition_plan(changes)
        if plan and not check_only:
            phase(tr("Benutzer einrichten", "Set up the user"), settings.user)
            result = setup_users.apply(plan, ACCOUNT_RECORD)
            emit(json.dumps(result, ensure_ascii=False))
            if active():
                active().checkpoint()
        account = settings.validate()
        if takeover and not check_only:
            handover_ready(settings)
        work = stage / "user"
        work.mkdir(mode=0o700)
        os.chown(work, account.pw_uid, account.pw_gid)
        phase(tr("Schlüssel und Konfiguration prüfen", "Check keys and configuration"))
        pins = json.loads(keys("prepare", account, work, settings, source))
        pins.update(server_keys.prepare(stage))
        from setup_account import public_key
        from login_keys import public_line, fingerprint, check_login_mode
        candidate_key = public_key(pins["client_public"].encode())
        check_login_mode(candidate_key, settings.require_fido2)
        pins["client"] = fingerprint(candidate_key)
        write(stage / "candidate-login.pub", public_line(candidate_key), 0o600)
        if comparison and any(pins[name] != expected for name, expected in comparison.items()):
            raise ValueError(tr("Der ausgewählte oder gespeicherte Schlüssel hat sich geändert. Bitte die Fingerabdrücke erneut prüfen.",
                                "The selected or saved key changed. Please review the fingerprints again."))
        emit(tr("Anmeldeschlüssel: ", "Login key: ") + pins["client"])
        emit(tr("Server-Hostschlüssel: ", "Server host key: ") + pins["host"])
        banner = b""
        if settings.banner:
            template = Path(settings.banner)
            if template == BANNER and not template.exists():
                template = HERE / "login_banner.txt"
            banner = keys("banner", account, work, settings, template)
            write(stage / "banner.txt", banner)
        write(stage / "candidate.toml", settings.dump())
        # Disposable loopback identity, never installed as an authorized login.
        probe = replace(settings, require_fido2=False, banner=str(stage / "banner.txt") if banner else "")
        write(stage / "probe-settings.toml", probe.dump())
        library = args.bundle / "root" / DSO if args.bundle else Path("/") / DSO
        if check_only:
            phase(tr("Produktive Anmeldung prüfen", "Test the production login path"))
            setup_production_probe.check(stage, settings, library, as_user)
            emit(tr("Produktiver lokaler Anmeldepfad bestanden. Konfiguration, Benutzer und Dienste wurden nicht aktiviert oder verändert.",
                    "Production local login path passed. Configuration, users and services were not activated or changed."))
            return {"checked": True, "settings": settings, "pins": pins, "takeover": False}
        takeover = activate(stage, settings, banner, takeover, args.bundle, pins["client"])
        committed = True
        emit(tr("Produktiver lokaler Login mit PAM und Sitzung bestanden; öffentlicher Listener, Hostschlüssel und Fremdschlüssel-Ablehnung geprüft.", "Production local login with PAM and session passed; public listener, host key and foreign-key rejection checked."))
        return {"checked": False, "settings": settings, "pins": pins, "takeover": takeover}
    except BaseException:
        # A committed installation can have interrupted journal cleanup; never
        # remove its live user. recover() resolves the recorded commit first.
        if RECORD.exists():
            record = json.loads(RECORD.read_text())
            if record.get("phase") == "committed":
                committed = True
        if not committed:
            recover_all()
        raise
    finally:
        if plan:
            plan.password = None
        if not RECORD.exists() and stage.exists():
            shutil.rmtree(stage)


def setup(args, ui=None):
    if setup_switch.PENDING.exists():
        raise RuntimeError(tr("Ein OpenSSH-Wechsel wartet auf Bestätigung. Über eine neue HotStone-Verbindung bestätigen oder --rollback-openssh verwenden.",
                              "An OpenSSH handover is awaiting confirmation. Confirm through a new HotStone connection or use --rollback-openssh."))
    automatic = args.config or (args.apply or args.check) and CONFIG.is_file()
    if args.apply and not (args.config or CONFIG.exists()):
        raise ValueError(tr("Die HotStone-Konfiguration fehlt. Bitte zuerst das interaktive Setup ausführen.",
                            "The HotStone configuration is missing. Run interactive setup first."))
    if automatic:
        settings = Settings.load(args.config or CONFIG)
        settings = replace(settings, language=args.lang or settings.language)
        set_language(settings.language)
        # A saved policy describes intent; every later service switch is still
        # explicitly requested, using fresh externally verified connections.
        return run_candidate(args, settings, "", args.request_openssh_switch, None, check_only=args.check)
    while True:
        try:
            draft, action = dialog(ui, defaults(), inspect_key, force_check=args.check)
            try:
                return run_candidate(args, draft.settings, draft.source,
                                     draft.settings.ssh_policy == "deactivate" or args.request_openssh_switch,
                                     draft.comparison, draft.account, check_only=action == "check")
            finally:
                draft.clear_secret()
        except Navigation as nav:
            if nav.action != "restart":
                raise
            language_step(ui, get_language())


def final_pages(ui, result):
    execution = active()
    if result["checked"]:
        ui.page(9, tr("Funktionstest abgeschlossen", "Functional test complete"), [
            tr("Alle lokalen Funktionstests bestanden. Es wurde nichts aktiviert.",
               "All local functional tests passed. Nothing was activated."),
            tr("Der Test kann eine temporäre Hostidentität verwendet haben.",
               "The test may have used a temporary host identity.")])
        ui.ask(tr("Enter zum Beenden", "Press Enter to finish"), allow_back=False, allow_restart=False,
               enter_label=tr("Beenden", "Finish"), help_text=execution.text())
        return
    return setup_finish.summary(ui, result, execution, CONFIG)


def failure_lines(execution):
    """Describe only observed events. Full subprocess diagnostics stay in the log."""
    log = execution.text()
    if "lastlog2.db" in log or "pam_lastlog2" in log:
        why = "Linux could not use the login history database. Check /var/lib/lastlog."
    elif "separate logind session" in log:
        why = "Linux could not open a separate logind session. Check systemd-logind."
    elif "pam_open_session failed" in log:
        why = "PAM could not open the Linux session. Check the PAM journal."
    elif "Production login test failed" in log:
        why = "The temporary HotStone login failed. Check the server session log."
    else:
        why = "The last operation failed. Press F3 to review the error details."
    lines = ["[FAILED] " + why]
    if '"event": "session_denied"' in log or '"event":"session_denied"' in log:
        lines.append("The login reached the Linux session check. Review PAM and logind.")
    if RECORD.exists() or ACCOUNT_RECORD.exists():
        lines.append("[STOP] Recovery is incomplete. Check the log before using --recover.")
    result = getattr(execution, "account_rollback", {})
    if result.get("account_removed"):
        lines.append("Removed the new account    " + result["name"])
    if result.get("home_removed"):
        lines.append("Removed the new home directory.")
    if result.get("sudo_restored"):
        lines.append("Restored the previous sudo membership.")
    lines += ["", "1. Keep Window A open. Check server access before you retry.",
              "   Debian prerequisites installed in Step 1 remain on this server.",
              "2. Press F3 for the log. Press Enter to return to the server shell.",
              "3. At the root prompt, run this command to read the last log entries.",
              "tail -n 40 " + str(execution.log_path)]
    return lines


def wizard_restart(bundle):
    command = "sh ./install.sh --lang " + get_language() if bundle else "sudo hotstone-login-setup"
    return tr(
        "\n1. Fenster A auf dem Server bleibt geöffnet. Deine Eingaben wurden nicht übernommen.\n"
        "   Installierte Debian-Voraussetzungen bleiben erhalten.\n"
        "2. Nur wenn PowerShell auf dem PC in Fenster B auf eine Eingabe wartet,\n"
        "   dort Strg+C drücken. Warte auf die Eingabeaufforderung PS.\n"
        "3. Zurück in Fenster A diesen Befehl eingeben und Enter drücken.\n"
        "   Der Assistent startet erneut.",
        "\n1. Keep server Window A open. Your draft changes were not applied.\n"
        "   Installed Debian prerequisites stay installed.\n"
        "2. Only if PowerShell on your PC in Window B is waiting for input,\n"
        "   press Ctrl+C there. Wait for the PS prompt.\n"
        "3. Return to Window A. Enter this command and press Enter.\n"
        "   The setup wizard will restart.",
    ) + "\n\n" + command + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    for option in ("apply", "check", "switch-openssh", "confirm", "rollback-openssh", "recover", "authorize-local-removal"):
        mode.add_argument("--" + option, action="store_true")
    mode.add_argument("--windows-verifier", action="store_true", help="print the short, public PowerShell verifier")
    mode.add_argument("--check-openssh", action="store_true",
                      help="show the step 5 OpenSSH checks without changing services or preparing a switch")
    parser.add_argument("--config", type=Path, help="load settings from a TOML file")
    parser.add_argument("--bundle", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--request-openssh-switch", action="store_true", help="prepare the protected Debian OpenSSH handover")
    parser.add_argument("--lang", choices=("de", "en"), help="setup language / Setup-Sprache")
    parser.add_argument("--plain", action="store_true", help="use a plain terminal interface")
    parser.add_argument("--color", choices=("auto", "always", "never"), default="auto")
    args = parser.parse_args(argv)
    if args.windows_verifier:
        from setup_windows import verifier, session_source
        session_source()
        print(verifier(standalone=True))
        return 0
    stored_language = "en"
    try:
        import tomllib
        stored_language = tomllib.loads(CONFIG.read_text()).get("installer", {}).get("language", "en")
    except (OSError, ValueError, TypeError):
        pass
    set_language(args.lang or (stored_language if stored_language in ("de", "en") else "en"))
    command = args.check_openssh or args.apply or args.config or args.switch_openssh or args.confirm or args.rollback_openssh or args.recover or args.authorize_local_removal or args.check and CONFIG.exists()
    ui = None if command else Console(get_language(), args.plain, args.color)
    execution = None
    try:
        if ui and not args.lang:
            language_step(ui, get_language())
        if os.getuid() != 0:
            raise PermissionError(tr("Setup als root oder mit sudo starten. Die Schlüsselverwaltung läuft anschließend als gewählter Benutzer.",
                                     "Run setup as root or with sudo. Key management then runs as the selected user."))
        os.umask(0o022)
        os.environ.update(PATH="/usr/sbin:/usr/bin:/sbin:/bin", LC_ALL="C")
        if os.environ.get("DPKG_ROOT") or os.environ.get("SYSTEMD_OFFLINE") == "1" or not Path("/run/systemd/system").is_dir():
            raise RuntimeError(tr("Dieses Setup benötigt den laufenden Zielserver mit systemd.", "This setup requires the live target server running systemd."))
        if args.check_openssh:
            report = detect_ssh()
            print(tr("Erkannte Sitzung", "Detected session"), report["session_software"], report["confidence"])
            for item in report["services"]:
                if item.get("preserved") or item["name"] in setup_switch.OPENSSH:
                    print(item["name"], item["active_state"], item["enabled_state"], item["reason"])
            issues = switch_blockers(report)
            if issues:
                print(tr("Option 1 ist gesperrt.", "Option 1 is unavailable."), *issues, sep="\n")
                return 1
            print(tr("OpenSSH-Prüfung für Option 1 bestanden. Keine Dienste geändert.",
                     "Option 1 passed the OpenSSH checks. No services changed."))
            return 0
        from datetime import datetime, timezone
        import secrets
        log_path = Path("/var/log/hotstone-login") / ("setup-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(3) + ".log")
        execution = Execution(ui, log_path)
        set_execution(execution)
        def interrupted(*unused):
            if execution.phase == "changes":
                execution.cancel_pending = True
            else:
                raise Cancelled(tr("Setup abgebrochen.", "Setup cancelled."))
        for sig in (signal.SIGINT, signal.SIGHUP, signal.SIGTERM):
            signal.signal(sig, interrupted)
        result = None
        summary_lines = []
        with lock():
            execution.phase = "changes"
            if args.authorize_local_removal:
                setup_recovery_package.authorize_local_removal()
            elif args.rollback_openssh:
                setup_switch.rollback()
            elif args.confirm:
                setup_switch.confirm()
            elif args.switch_openssh:
                setup_switch.switch()
            elif args.recover:
                recover_all()
                emit(tr("Recovery-Prüfung abgeschlossen.", "Recovery check completed."))
            else:
                if RECORD.exists() or ACCOUNT_RECORD.exists():
                    if args.check or not ui:
                        raise RuntimeError(tr("Eine unterbrochene Installation wartet auf Wiederherstellung. Es wurden keine Prüflauf-Änderungen ausgeführt. Zuerst sudo hotstone-login-setup --recover ausführen (bei Erstinstallation ./install.sh --recover).",
                                              "An interrupted installation needs recovery. No test-run changes were made. First run sudo hotstone-login-setup --recover (for an initial installation: ./install.sh --recover)."))
                    ui.page(1, tr("Unterbrochene Einrichtung gefunden", "Interrupted setup found"), [
                        tr("Vor einem neuen Setup muss der gespeicherte Zustand wiederhergestellt werden.",
                           "The saved state must be recovered before a new setup."),
                        tr("Dabei können vorherige HotStone-Pakete, Schlüssel, Dienste und ausdrücklich angelegte Benutzer wiederhergestellt werden.",
                           "This may restore previous HotStone packages, keys, services and explicitly created users.")])
                    if not ui.yes(tr("Wiederherstellung jetzt ausdrücklich starten?", "Explicitly start recovery now?"), False,
                                  allow_back=False, allow_restart=False):
                        raise Cancelled(tr("Wiederherstellung noch ausstehend.", "Recovery is still pending."))
                    recover_all()
                execution.phase = "wizard"
                # The wizard does no changes. The execution phase switches at
                # the first approved mutation, inside run_candidate.
                result = setup(args, ui)
        execution.phase = "finish"
        if result:
            try:
                if ui:
                    ui.confirm_exit = True
                    summary_lines = final_pages(ui, result) or []
                elif not result["checked"]:
                    login_test(result["settings"], result["pins"], result["takeover"])
            except (OSError, UnicodeError, termios.error):
                execution.lose_terminal()
                execution.log(tr("Einrichtung/Prüfung abgeschlossen; das Terminal kann die Abschlusshinweise nicht mehr anzeigen.",
                                 "Setup/check completed; the terminal can no longer display the final guidance."))
        close_ui(ui)
        for line in summary_lines:
            emit(line)
        emit(tr("Prüfprotokoll: ", "Test log: ") + str(log_path))
        return 0
    except (Navigation, Cancelled, EOFError, KeyboardInterrupt):
        close_ui(ui)
        if execution and getattr(ui, "cancel_origin", ""):
            execution.log("User confirmed cancellation after " + ui.cancel_origin)
        message = tr("Setup beendet. Behalte deine aktuelle Serververbindung geöffnet.", "Setup stopped. Keep your current server connection open.")
        if execution and execution.phase == "wizard":
            message += wizard_restart(bool(args.bundle))
        if locals().get("result") and not result["checked"]:
            message += tr(" HotStone ist bereits installiert; nur der Abschlussdialog wurde geschlossen.",
                          " HotStone is already installed; only the final dialog was closed.")
        emit(message, error=True)
        if execution:
            emit(tr("Prüfprotokoll: ", "Test log: ") + str(execution.log_path), error=True)
        return 130
    except (OSError, KeyError, ValueError, TypeError, RuntimeError, sp.SubprocessError, termios.error) as error:
        message = tr("HotStone-Setup gestoppt: ", "HotStone setup stopped: ") + str(error)
        if execution and execution.ui and isinstance(ui, Console) and ui._tty:
            execution.log(message)
            try:
                lines = failure_lines(execution)
                ui.page(6 if execution.phase == "changes" else ui._step or 1,
                        tr("Einrichtung angehalten", "Setup stopped"), lines)
                ui.ask(tr("Enter zur Shell", "Enter to return to shell"), allow_back=False,
                       allow_restart=False, help_text=execution.text())
                message = lines[0]
            except (Navigation, Cancelled, OSError, EOFError, KeyboardInterrupt, termios.error):
                message = tr("Setup angehalten.", "Setup stopped. Check the test log.")
        close_ui(ui)
        emit(message, error=True)
        if execution:
            emit(tr("Details im Protokoll: ", "Details in the log: ") + str(execution.log_path), error=True)
        return 1
    finally:
        close_ui(ui)
        if execution:
            execution.close()
        set_execution(None)


if __name__ == "__main__":
    sys.exit(main())


