"""Read-only, conservative identification of server-side SSH software.

Process names and SSH_CONNECTION alone are not proof. Only Debian's packaged,
unmodified-by-drop-in ssh.service/ssh.socket are eligible for the existing
OpenSSH handover. This report never stops, enables or changes a service.
"""
import os
from pathlib import Path
import re
import subprocess

from setup_i18n import tr
from session_evidence import authenticated_ancestor

_PROPERTIES = (
    "Id", "LoadState", "ActiveState", "UnitFileState", "FragmentPath",
    "DropInPaths", "ExecStart", "Triggers", "MainPID", "ControlGroup", "User", "InvocationID",
    "Type", "Listen", "Accept", "NeedDaemonReload",
)
OPENSSH_UNITS = ("ssh.socket", "ssh.service")
KEYGEN = "sshd-keygen.service"
LOCAL_SOCKET = "sshd-unix-local.socket"
_KNOWN_UNITS = ("ssh.service", "ssh.socket", "sshd.service", "sshd.socket", "dropbear.service", "dropbear.socket",
                "hotstone-login.socket", "hotstone-login.service")
_OPENSSH_EXES = {
    "/usr/sbin/sshd", "/usr/lib/openssh/sshd-session", "/usr/lib/openssh/sshd-auth",
    "/usr/libexec/openssh/sshd-session", "/usr/libexec/openssh/sshd-auth",
}
_DROPBEAR_EXES = {"/usr/sbin/dropbear", "/usr/bin/dropbear", "/sbin/dropbear"}
_UNIT = re.compile(r"[A-Za-z0-9_.@:\\-]+\.(?:service|socket)")


def _run(arguments, runner, failure=""):
    """No shell, no pager, no mutation and a bounded wait/output."""
    try:
        result = runner(arguments, capture_output=True, text=True, timeout=4, check=False,
                        env={**os.environ, "LC_ALL": "C", "SYSTEMD_PAGER": "", "SYSTEMD_COLORS": "0"})
    except (OSError, subprocess.SubprocessError):
        return failure
    data = result.stdout or ""
    if result.returncode != 0 or len(data) > 262144:
        return failure
    return data


def _processes(proc_root, pid):
    result, visited = [], set()
    for _ in range(64):
        if pid <= 0 or pid in visited:
            break
        visited.add(pid)
        base = proc_root / str(pid)
        try:
            raw = (base / "stat").read_text()
            _, separator, tail = raw.rpartition(") ")
            if not separator:
                break
            ppid = int(tail.split()[1])
        except (OSError, ValueError, IndexError):
            break
        try:
            exe = os.readlink(base / "exe")
        except OSError:
            exe = ""
        try:
            command = (base / "cmdline").read_bytes()[:16384].split(b"\0")
            arguments = [part.decode("utf-8", "replace") for part in command if part]
        except OSError:
            arguments = []
        try:
            cgroup = (base / "cgroup").read_text()[:16384]
        except OSError:
            cgroup = ""
        result.append({"pid": pid, "exe": exe, "arguments": arguments, "cgroup": cgroup})
        pid = ppid
    return result


def _package_owner(path, runner, cache):
    if not path or not path.startswith("/") or "\n" in path:
        return set()
    if path not in cache:
        output = _run(["dpkg-query", "-S", path], runner)
        owners = set()
        for line in output.splitlines():
            if ": " not in line:
                continue
            packages, reported_path = line.rsplit(": ", 1)
            if reported_path != path:
                continue
            owners.update(package.strip().split(":")[0] for package in packages.split(","))
        cache[path] = owners
    return cache[path]


def _package_files_unchanged(paths, runner, cache, package="openssh-server"):
    """Reject in-place edits too; package ownership alone does not prove stock files.

    OpenSSH configuration files may legitimately differ. Only the files being
    used as evidence here must match their installed package verification data.
    An unavailable or unparseable verification result is not positive evidence.
    """
    key = ("verification", package)
    if key not in cache:
        changed = None
        try:
            result = runner(["dpkg", "--verify", package], capture_output=True, text=True, timeout=4,
                            check=False, env={**os.environ, "LC_ALL": "C"})
            if result.returncode in (0, 1) and not (result.returncode and not (result.stdout or "").strip()):
                changed = set()
                for line in (result.stdout or "").splitlines():
                    if not line.strip():
                        continue
                    match = re.fullmatch(r"\S{9}\s+(?:c\s+)?(/.+)", line)
                    if not match:
                        changed = None
                        break
                    changed.add(match[1])
        except (OSError, subprocess.SubprocessError):
            pass
        cache[key] = changed
    changed = cache[key]
    if changed is None:
        return False
    aliases = set(paths)
    for path in paths:
        if path.startswith("/usr/lib/"):
            aliases.add(path.removeprefix("/usr"))
        elif path.startswith("/lib/"):
            aliases.add("/usr" + path)
    return not aliases.intersection(changed)


def _unit_info(name, runner):
    args = ["systemctl", "--no-pager", "show", name]
    for prop in _PROPERTIES:
        args += ["-p", prop]
    text = _run(args, runner)
    if not text:
        return None
    info = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if not sep:
            continue
        # systemctl may emit one Listen= per endpoint. Never lose an earlier
        # TCP or VSOCK endpoint just because the last line is a local socket.
        info[key] = info[key] + "\n" + value if key in info else value
    if info.get("LoadState") not in ("loaded", "masked", "error", "bad-setting"):
        return None
    return info


def _exec_path(value):
    match = re.search(r"(?:^|[ {;])path=([^ ;}]+)", value)
    return match[1] if match else ""


def _service_software(name, info, runner, owners):
    executable = _exec_path(info.get("ExecStart", ""))
    if executable in _OPENSSH_EXES:
        return "OpenSSH"
    if executable in _DROPBEAR_EXES:
        return "Dropbear"
    if name in ("hotstone-login.service", "hotstone-login.socket", "hotstone-login-restore-openssh.service"):
        return "HotStone"
    # Socket names alone are only a hint; corroborated against their service below.
    if name in ("ssh.socket", "sshd.socket"):
        return "unknown"
    if name.startswith("dropbear") and "dropbear" in _package_owner(info.get("FragmentPath", ""), runner, owners):
        return "Dropbear"
    return "unknown"


def _supported_service(name, info, runner, owners):
    if name != "ssh.service" or info.get("LoadState") != "loaded":
        return False
    if info.get("FragmentPath") not in ("/usr/lib/systemd/system/ssh.service", "/lib/systemd/system/ssh.service"):
        return False
    if info.get("DropInPaths", "unknown").strip():
        return False
    if _exec_path(info.get("ExecStart", "")) != "/usr/sbin/sshd":
        return False
    return ("openssh-server" in _package_owner(info["FragmentPath"], runner, owners)
            and "openssh-server" in _package_owner("/usr/sbin/sshd", runner, owners)
            # Modern OpenSSH executes split session/auth helpers. A modified
            # helper must fail the initial gate just like a modified sshd.
            and _package_files_unchanged((info["FragmentPath"], *_OPENSSH_EXES), runner, owners))


def _supported_socket(name, info, service_supported, runner, owners):
    return bool(name == "ssh.socket" and service_supported and info.get("LoadState") == "loaded"
                and info.get("FragmentPath") in ("/usr/lib/systemd/system/ssh.socket", "/lib/systemd/system/ssh.socket")
                and not info.get("DropInPaths", "unknown").strip()
                and set(info.get("Triggers", "").split()) == {"ssh.service"}
                and "openssh-server" in _package_owner(info["FragmentPath"], runner, owners)
                and _package_files_unchanged((info["FragmentPath"],), runner, owners))


def _preserved_helper(name, info, runner, owners):
    """Prove a helper's role without ever making it a switch or recovery target."""
    if name not in (KEYGEN, LOCAL_SOCKET):
        return ""
    if (info.get("Id") != name or info.get("LoadState") != "loaded"
            or info.get("DropInPaths") != "" or info.get("NeedDaemonReload") != "no"
            or info.get("Triggers") != ""):
        return ""
    path = info.get("FragmentPath", "")
    if name == LOCAL_SOCKET:
        if (path == "/run/systemd/generator/sshd-unix-local.socket"
                and info.get("UnitFileState") == "generated"
                and info.get("Accept") == "yes"
                and info.get("Listen") == "/run/ssh-unix-local/socket (Stream)"):
            return "local-unix"
        return ""
    command = info.get("ExecStart", "")
    keygen = "/usr/bin/ssh-keygen"
    if (path not in ("/usr/lib/systemd/system/" + KEYGEN, "/lib/systemd/system/" + KEYGEN)
            or info.get("Type") != "oneshot" or info.get("User", "") not in ("", "root")
            or _exec_path(command) not in ("ssh-keygen", keygen)
            or command.count("path=") != 1 or command.count("argv[]=") != 1
            or not re.search(r"argv\[\]=(?:/usr/bin/)?ssh-keygen -A\s*;", command)):
        return ""
    if ("openssh-server" in _package_owner(path, runner, owners)
            and "openssh-client" in _package_owner(keygen, runner, owners)
            and _package_files_unchanged((path,), runner, owners)
            and _package_files_unchanged((keygen,), runner, owners, "openssh-client")):
        return "host-keys"
    return ""


def unit_blockers(report):
    """Use the same decision in step 5, --apply and both pre-stop checks."""
    issues = list(report.get("inventory_errors", ()))
    for item in report.get("services", []):
        name = item.get("name", "")
        if item.get("software") == "HotStone":
            continue
        if name in OPENSSH_UNITS:
            if item.get("supported"):
                continue
            reason = tr("Debian-Originaldatei oder Startkonfiguration nicht bestätigt",
                        "could not verify the Debian unit and its start settings")
        elif not (item.get("active") or item.get("enabled")
                  or item.get("active_state", "inactive") not in ("inactive", "failed")):
            continue
        elif ((name == KEYGEN and item.get("preserved") == "host-keys")
              or (name == LOCAL_SOCKET and item.get("preserved") == "local-unix")):
            continue
        elif name == KEYGEN:
            reason = tr("Herkunft oder Startbefehl des Schlüsselgenerators ungeprüft",
                        "could not verify the host key generator and its command")
        elif name == LOCAL_SOCKET:
            reason = tr("kein bestätigter rein lokaler Debian-Socket",
                        "could not verify a local-only Debian socket")
        else:
            reason = tr("zusätzlicher SSH-Dienst oder Socket außerhalb der Umschaltung",
                        "additional service or socket outside the handover")
        state = item.get("active_state") or ("active" if item.get("active") else "inactive")
        boot = item.get("enabled_state") or ("enabled" if item.get("enabled") else "disabled")
        issues.append(f"{name} ({state}, {boot}) — {reason}.")
    return issues


def _inventory(processes, runner, owners):
    names = list(_KNOWN_UNITS)
    errors = []
    running = set()
    # Include named custom session units without treating them as safe to stop.
    for process in processes:
        for unit in _UNIT.findall(process["cgroup"]):
            if unit not in names and not unit.startswith(("user@", "session-")):
                names.append(unit)
    listing = _run(["systemctl", "--no-pager", "--no-legend", "--plain", "list-units", "--all",
                    "--type=service", "--type=socket"], runner, failure=None)
    if listing is None:
        errors.append(tr("Die systemd-Dienstliste konnte nicht vollständig gelesen werden.",
                         "Could not read the complete systemd service list."))
    for line in (listing or "").splitlines():
        bits = line.split()
        name = bits[0] if bits else ""
        if name == "●" and len(bits) > 1:
            bits = bits[1:]
            name = bits[0]
        if _UNIT.fullmatch(name) and any(part in name.lower() for part in ("ssh", "dropbear", "hotstone")):
            if name not in names:
                names.append(name)
            if len(bits) > 2 and bits[2] not in ("inactive", "failed"):
                running.add(name)
    if len(names) > 64:
        errors.append(tr("Mehr als 64 relevante Dienste gefunden. Eine vollständige Prüfung ist nicht möglich.",
                         "More than 64 relevant units were found. A complete check is unavailable."))
    raw = {}
    for name in names[:64]:
        info = _unit_info(name, runner)
        if info is None:
            if name in running:
                errors.append(name + tr(" konnte nicht geprüft werden.", " could not be inspected."))
            continue
        canonical = info.get("Id", name)
        if not _UNIT.fullmatch(canonical):
            canonical = name
        raw.setdefault(canonical, info)
    service_info = raw.get("ssh.service", {})
    service_supported = _supported_service("ssh.service", service_info, runner, owners)
    service_software = _service_software("ssh.service", service_info, runner, owners)
    result = []
    for name, info in raw.items():
        software = _service_software(name, info, runner, owners)
        if name in ("ssh.socket", "sshd.socket") and service_software == "OpenSSH" and "ssh.service" in info.get("Triggers", "").split():
            software = "OpenSSH"
        supported = (_supported_service(name, info, runner, owners) or
                     _supported_socket(name, info, service_supported, runner, owners))
        preserved = _preserved_helper(name, info, runner, owners)
        result.append({
            "name": name, "software": software,
            "active": info.get("ActiveState") == "active",
            "enabled": info.get("UnitFileState") in ("enabled", "enabled-runtime"),
            "supported": supported,
            "preserved": preserved,
            "active_state": info.get("ActiveState", "unknown"),
            "enabled_state": info.get("UnitFileState", "unknown"),
            "reason": (tr("Lokaler Debian-Socket bleibt erhalten.", "The local Debian socket is preserved.")
                       if preserved == "local-unix" else
                       tr("Debian-Schlüsselgenerator bleibt erhalten.", "The Debian host key generator is preserved.")
                       if preserved == "host-keys" else
                       tr("Standard-Debian-OpenSSH-Unit über Paket, Pfad und Startkommando zugeordnet.",
                          "Standard Debian OpenSSH unit identified by package, path and start command.")
                       if supported else tr("Keine sicher zugeordnete Standard-Debian-OpenSSH-Unit; keine automatische Deaktivierung.",
                                            "Not a verified standard Debian OpenSSH unit; automatic deactivation is unavailable.")),
        })
    return result, raw, errors


def detect_ssh(*, proc_root=Path("/proc"), pid=None, runner=None, environ=None):
    """Return server SSH evidence without guessing the remote GUI or PC OS.

    Optional inputs exist for isolated fixture tests; normal callers use no args.
    A terminal multiplexer prevents claiming which attachment carries this view.
    """
    runner = runner or subprocess.run
    environ = os.environ if environ is None else environ
    processes = _processes(Path(proc_root), os.getpid() if pid is None else pid)
    owners = {}
    services, units, errors = _inventory(processes, runner, owners)
    software, confidence = "unknown", "unknown"
    explanation = tr("Die SSH-Software dieser Sitzung konnte nicht sicher ermittelt werden. Vorhandene Dienste werden separat angezeigt.",
                     "The SSH software carrying this session could not be established. Installed services are shown separately.")
    multiplexed = any(Path(p["exe"]).name in ("tmux", "screen") for p in processes)
    if multiplexed:
        explanation = tr("Die Sitzung läuft über tmux oder screen. Der derzeit verbundene SSH-Dienst ist damit nicht sicher zuzuordnen.",
                         "The session runs through tmux or screen. Its currently attached SSH service cannot be identified reliably.")
    else:
        authenticated = None
        try:
            authenticated = authenticated_ancestor(units.get("hotstone-login.service", {}),
                                                     pid=os.getpid() if pid is None else pid,
                                                     proc_root=proc_root)
        except (OSError, ValueError, KeyError):
            pass
        if authenticated is not None:
            software, confidence = "HotStone", "high"
            explanation = tr("Ein privilegierter HotStone-PAM-Monitor in der eigenen Prozesskette bestätigt diese Anmeldung; Benutzer, Boot und aktuelle Dienstinstanz stimmen überein.",
                             "A privileged HotStone PAM monitor in this process ancestry confirms the login; its user, boot and current service invocation match.")
        for process in processes:
            if authenticated is not None:
                break
            executable = process["exe"]
            if executable in _OPENSSH_EXES:
                software = "OpenSSH"
                confidence = "high" if "openssh-server" in _package_owner(executable, runner, owners) else "medium"
                explanation = tr("Ein OpenSSH-Serverprozess wurde in der Prozesskette dieser Sitzung erkannt.",
                                 "An OpenSSH server process was found in this session's process ancestry.")
                if confidence == "medium":
                    explanation += " " + tr("Die Paketzuordnung ist nicht bestätigt.", "Its package ownership is unconfirmed.")
                break
            if executable in _DROPBEAR_EXES:
                software = "Dropbear"
                confidence = "high" if {"dropbear", "dropbear-bin"} & _package_owner(executable, runner, owners) else "medium"
                explanation = tr("Ein Dropbear-Serverprozess wurde erkannt. Automatische Deaktivierung wird dafür nicht angeboten.",
                                 "A Dropbear server process was detected. Automatic deactivation is unavailable for it.")
                break
            if (re.fullmatch(r"/usr/bin/python3(?:\.\d+)?", executable)
                    and "/usr/lib/hotstone-login/hotstone_logind.py" in process["arguments"]
                    and re.search(r"/hotstone-login@[^/\n]+\.service(?:/|\n|$)", process["cgroup"])):
                software, confidence = "HotStone", "medium"
                explanation = tr("Die Prozesskette weist auf eine frühere HotStone-Instanz hin. Ein privilegierter Nachweis der aktuellen Anmeldung fehlt.",
                                 "The process ancestry indicates a legacy HotStone instance. Privileged evidence of the current authenticated login is unavailable.")
                break
        if software == "unknown" and not environ.get("SSH_CONNECTION") and not environ.get("SSH_TTY"):
            if any(p["exe"] in ("/usr/bin/login", "/bin/login", "/sbin/agetty", "/usr/sbin/agetty") for p in processes):
                software, confidence = "console", "medium"
                explanation = tr("Die Prozesskette weist auf eine lokale Serverkonsole hin.",
                                 "The process ancestry indicates a local server console.")
    explanation += " " + tr("Das Betriebssystem und das Terminalprogramm des lokalen Computers lassen sich daraus nicht ableiten.",
                             "This does not identify the operating system or terminal application on your local computer.")
    return {"session_software": software, "confidence": confidence, "services": services,
            "inventory_errors": errors, "explanation": explanation}
