"""Explicit two-connection handover from Debian OpenSSH, with an independent rollback."""
from contextlib import nullcontext
from datetime import datetime, timedelta, timezone
import ipaddress
from pathlib import Path
import os
import time

from setup_config import ACTIVE, STATE, SOCKET, Settings
from setup_system import ctl, save, unit_state, restore_unit
from setup_wizard import local_addresses
from setup_guidance import connection, status
from setup_detection import OPENSSH_UNITS, detect_ssh, unit_blockers
from setup_i18n import tr
from setup_runtime import active
from setup_recovery import capture as capture_recovery, prepare_restore, verify_current, read_pending
from session_evidence import authenticated_ancestor
from setup_package_guard import handover_barrier
from setup_service import read_status

REQUEST = STATE / "openssh-request.json"
PENDING = STATE / "openssh-pending.json"
RESULT = STATE / "openssh-result.json"
RESTORE = "hotstone-login-restore-openssh.service"
TIMER = "hotstone-login-restore-openssh.timer"
OPENSSH = OPENSSH_UNITS
SERVICE = "hotstone-login.service"
PROC = Path("/proc")


def _say(*arguments, **kwargs):
    # A disconnected terminal must not interrupt restoring the listener or
    # clearing a completed recovery journal. State/service errors still escape.
    try:
        print(*arguments, **kwargs)
    except OSError:
        pass


def _diagnostic(function, *arguments, **kwargs):
    try:
        return function(*arguments, **kwargs)
    except OSError:
        return None


def _hotstone_ready(settings):
    if not settings.autostart or ctl("is-enabled", SERVICE) != "enabled":
        return False
    try:
        read_status(settings, require_active=True)
    except (OSError, RuntimeError, ValueError):
        return False
    return True


def _package_ready():
    for name in ("package-changing", "native-package-changing"):
        marker = PENDING.parent / name
        if marker.exists() or marker.is_symlink():
            raise RuntimeError(tr("Ein HotStone-Paketwechsel ist noch nicht abgeschlossen. Zuerst die Paketkonfiguration abschließen, bevor OpenSSH deaktiviert wird.",
                                  "A HotStone package change is incomplete. Finish package configuration before disabling OpenSSH."))


def stamp():
    return dict(boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                usec=time.monotonic_ns() // 1000)


def _host_public():
    # Derive the pin from the root-owned private identity actually used by the
    # broker. A public file left over from an older setup is not authoritative.
    from server_keys import load_host
    from login_keys import public_line
    return public_line(load_host().public_key()).decode().strip()


def _connection(settings, action="", expected=""):
    connection(settings, action, expected, host_public=_host_public())


def session(since, settings, action):
    # The PAM monitor stays root in a logind session scope. Its private record
    # binds the caller's real ancestry to one independently authenticated SSH
    # connection. A second channel in that connection retains the same UUID.
    record = None
    try:
        fields = ctl("show", SERVICE, "-p", "LoadState", "-p", "ActiveState", "-p", "MainPID",
                     "-p", "User", "-p", "InvocationID")
        props = dict(line.split("=", 1) for line in fields.splitlines() if "=" in line)
        record = authenticated_ancestor(props, pid=os.getpid(), proc_root=PROC, user=settings.user)
    except (OSError, ValueError, KeyError, RuntimeError):
        pass
    if record is None:
        _connection(settings, action, since.get("client", ""))
        raise PermissionError(tr("Führe diesen Schritt über eine neue direkte HotStone-Anmeldung von deinem Computer aus.",
                                 "Run this step from a fresh direct HotStone login from your computer."))
    address = ipaddress.ip_address(record["peer"])
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    local = {item.ipv4_mapped if isinstance(item, ipaddress.IPv6Address) and item.ipv4_mapped else item
             for item in local_addresses()}
    if address.is_loopback or address.is_unspecified or address.is_multicast or address in local:
        _connection(settings, action, since.get("client", ""))
        raise ValueError(tr("Öffne eine neue externe HotStone-Verbindung von deinem Computer.",
                            "Open a new external HotStone connection from your computer."))
    if record["boot"] == since["boot"] and record["usec"] <= since["usec"]:
        _connection(settings, action, since.get("client", ""))
        raise ValueError(tr("Diese Sitzung wurde vor dem Übergabeschritt geöffnet. Verwende den oben angezeigten Befehl für eine neue Verbindung.",
                            "This session predates the handover step. Use the fresh connection command above."))
    return record["connection"]


def _standard_states():
    """Recheck package/unit provenance at the moment of an actual handover."""
    report = detect_ssh()
    issues = unit_blockers(report)
    if issues:
        raise ValueError(" ".join(issues) + tr(" Prüfe eigene Units und Drop-ins zuerst.",
                                              " Review custom units and drop-ins first."))
    states = {}
    for service in report["services"]:
        name = service["name"]
        if name not in OPENSSH or not service.get("supported"):
            continue
        current = unit_state(name)
        if current["active"] or current["enabled"] in ("enabled", "enabled-runtime"):
            if current["enabled"] not in ("enabled", "enabled-runtime", "disabled", "static", "indirect"):
                raise ValueError(tr("Prüfe die besondere Autostart-Einstellung für {unit} vor der Übergabe.",
                                    "Inspect the custom boot setting for {unit} before switching.").format(unit=name))
            states[name] = current
    # Socket first prevents a still-listening socket from starting ssh.service.
    return {name: states[name] for name in OPENSSH if name in states}


def _validate_restore_targets(state):
    if not isinstance(state, dict):
        raise ValueError("Invalid OpenSSH handover journal")
    units = state.get("units")
    if not isinstance(units, dict) or not units or set(units) - set(OPENSSH):
        raise ValueError(tr("Die gespeicherte Übergabe enthält fremde Units. Eine manuelle Prüfung ist erforderlich.",
                            "The saved handover contains unrelated units. Manual review is required."))
    for before in units.values():
        if (not isinstance(before, dict) or type(before.get("active")) is not bool
                or before.get("enabled") not in ("enabled", "enabled-runtime", "disabled", "static", "indirect")):
            raise ValueError(tr("Die gespeicherten OpenSSH-Zustände sind ungültig. Die Recovery bleibt zur manuellen Prüfung offen.",
                                "The saved OpenSSH states are invalid. Recovery remains pending for manual review."))


def _verify_restore_targets(state):
    _validate_restore_targets(state)
    if "recovery" in state:
        verify_current(state["recovery"], state["units"])
        return
    # Compatibility for an old journal created before recovery snapshots existed.
    # Package hooks block upgrades during an open handover; a manually copied old
    # journal cannot safely be retroactively blessed with a fresh snapshot.
    supported = {item["name"] for item in detect_ssh()["services"] if item.get("supported")}
    for unit in state["units"]:
        if unit not in supported:
            raise ValueError(tr("{unit} wurde seit der Übergabe verändert oder ist nicht mehr sicher zugeordnet. Die Recovery bleibt offen; prüfe die Unit manuell.",
                                "{unit} changed since handover or can no longer be verified. Recovery remains pending; inspect the unit manually.").format(unit=unit))


def _expired(state):
    now = stamp()
    return (state["boot"] != now["boot"] or now["usec"] < state["usec"]
            or now["usec"] - state["usec"] >= 300_000_000)


def rollback():
    execution = active()
    with execution.recovery() if execution is not None else nullcontext():
        if not PENDING.exists() and not PENDING.is_symlink():
            _say(tr("Keine OpenSSH-Übergabe wartet auf Bestätigung. Es wurden keine Dienste geändert.",
                     "No OpenSSH handover is awaiting confirmation. No services were changed."))
            return
        state = read_pending(PENDING)
        _validate_restore_targets(state)
        recovery = None
        if "recovery" in state:
            recovery = prepare_restore(state["recovery"], state["units"])
        else:
            _verify_restore_targets(state)
        for unit in OPENSSH:
            if unit in state["units"]:
                restore_unit(unit, state["units"][unit])
        # Never cancel the fallback before all previous access is restored.
        save(RESULT, {"outcome": "restored", **({"recovery": recovery} if recovery else {})})
        PENDING.unlink()
        ctl("stop", TIMER)
        ctl("disable", RESTORE)
        _say(tr("Die bisherigen Debian-OpenSSH-Dienst-, Socket- und Autostart-Einstellungen wurden wiederhergestellt.",
                 "Previous Debian OpenSSH service and socket settings restored."))
        _diagnostic(status)


def switch():
    if PENDING.exists() or PENDING.is_symlink():
        _connection(Settings.load(ACTIVE), "confirm", read_pending(PENDING).get("client", ""))
        raise ValueError(tr("Die OpenSSH-Übergabe wartet bereits auf Bestätigung. Verwende den oben angezeigten Befehl.",
                            "OpenSSH handover is already waiting for confirmation. Use the command above."))
    if not REQUEST.is_file():
        status()
        raise ValueError(tr("Es ist keine Übergabe vorbereitet. Starte sie auf dem Server mit: ",
                            "No handover is prepared. To request one, run on the server: ")
                         + "sudo hotstone-login-setup --apply --request-openssh-switch")
    settings = Settings.load(ACTIVE)
    _package_ready()
    request = read_pending(REQUEST)
    who = session(request, settings, "switch-openssh")
    client = request.get("client", "")
    if not _hotstone_ready(settings):
        raise ValueError(tr("Aktiviere den HotStone-Listener und seinen Autostart vor der Übergabe.",
                            "Activate the HotStone listener and enable its autostart before switching."))
    # Take the package coordination barrier BEFORE the snapshot, and retain it
    # until PENDING is durable and OpenSSH has stopped (or recovery completed).
    # Later dpkg/APT hooks see PENDING and refuse mutations for the short window.
    with handover_barrier():
        states = _standard_states()
        if not states:
            raise ValueError(tr("Debian OpenSSH hat keinen aktiven oder für Autostart aktivierten Dienst bzw. Socket zur Übergabe.",
                                "Debian OpenSSH has no active or enabled service or socket to switch."))
        recovery = capture_recovery(states)
        _say(tr("Neue Verbindung geprüft. Der aktuelle OpenSSH-Zustand wird gesichert und die unabhängige systemd-Recovery aktiviert.",
                 "Fresh connection verified. Saving current OpenSSH state and arming independent systemd recovery."), flush=True)
        saved = {"first": who, "units": states, "client": client, "recovery": recovery}
        save(PENDING, {**stamp(), **saved})
        try:
            ctl("enable", RESTORE)  # Covers a reboot during the five-minute interval.
            ctl("restart", TIMER)
            if ctl("is-active", TIMER) != "active":
                raise RuntimeError(tr("Der Recovery-Timer konnte nicht gestartet werden.",
                                      "The recovery timer did not start."))
            _package_ready()
            if _standard_states() != states:
                raise ValueError(tr("Der OpenSSH-Zustand wurde während der Vorbereitung verändert. Die Übergabe wurde abgebrochen.",
                                    "The OpenSSH state changed during preparation. The handover was cancelled."))
            verify_current(recovery, states)
            _say(tr("Die Recovery ist aktiviert. Debian OpenSSH wird jetzt angehalten.",
                     "Recovery is armed. Stopping Debian OpenSSH now."), flush=True)
            for unit, before in states.items():
                if before["enabled"] in ("enabled", "enabled-runtime"):
                    ctl("disable", *(["--runtime"] if before["enabled"] == "enabled-runtime" else []), unit)
                if before["active"]:
                    ctl("stop", unit)
            stopped = stamp()
            save(PENDING, {**stopped, **saved})
            ctl("restart", TIMER)
            if ctl("is-active", TIMER) != "active":
                raise RuntimeError(tr("Der Recovery-Timer läuft nach der Übergabe nicht. OpenSSH wird wiederhergestellt.",
                                      "The recovery timer is not active after handover. Restoring OpenSSH."))
        except BaseException:
            rollback()
            raise
    REQUEST.unlink()
    remaining = max(0, 300_000_000 - (stamp()["usec"] - stopped["usec"]))
    until = datetime.now(timezone.utc) + timedelta(microseconds=remaining)
    _say(tr("Der OpenSSH-Netzwerkzugang ist angehalten. Bestätige über eine neue HotStone-Verbindung bis {time}.",
             "OpenSSH network access has stopped. Confirm from a new HotStone connection by {time}.").format(time=f"{until:%H:%M:%S UTC}"))
    _say(tr("Der Server stellt OpenSSH nach fünf Minuten oder bei einem Neustart vor der Bestätigung wieder her.",
             "The server restores the previous OpenSSH settings after five minutes or if it reboots before confirmation."))
    _say(tr("Sofortige Wiederherstellung in einem offenen Serverterminal: ",
             "For immediate recovery in an open server terminal: ") + "sudo hotstone-login-setup --rollback-openssh")
    _say(tr("Warte auf die lokale Eingabeaufforderung in Fenster B. Der nächste Befehlsblock öffnet eine zweite Verbindung.",
             "Wait for the local prompt in Window B. This next block opens a second connection."))
    _say(tr("Erwartete Meldung: ‚Neue HotStone-Verbindung bestätigt‘. Falls die Anmeldung fehlschlägt, warte auf die OpenSSH-Recovery.",
             "Expect 'New HotStone connection confirmed'. If login fails, wait for OpenSSH recovery."))
    _diagnostic(_connection, settings, "confirm", client)


def confirm():
    if not PENDING.exists() and not PENDING.is_symlink():
        status()
        if REQUEST.is_file():
            _connection(Settings.load(ACTIVE), "switch-openssh", read_pending(REQUEST).get("client", ""))
            raise ValueError(tr("Die Übergabe ist vorbereitet. OpenSSH wurde durch diese Anforderung noch nicht angehalten. Verwende den oben angezeigten Übergabebefehl.",
                                "Handover is prepared. OpenSSH has not been stopped by this request. Run the switch command above."))
        if RESULT.exists():
            outcome = read_pending(RESULT).get("outcome")
            if outcome == "confirmed":
                _say(tr("Die letzte Übergabe wurde bestätigt. Eine weitere Bestätigung ist nicht nötig. Oben stehen die aktuellen Unit-Zustände.",
                         "The last handover was confirmed. No new confirmation is needed. See current unit states above."))
                return
            if outcome == "restored":
                raise ValueError(tr("Die vorige Übergabe hat OpenSSH wiederhergestellt. Starte einen neuen Versuch im Serverterminal mit: ",
                                    "The previous handover restored OpenSSH. To try again, run in the server terminal: ")
                                 + "sudo hotstone-login-setup --apply --request-openssh-switch")
        raise ValueError(tr("Es gibt keine Übergabe zu bestätigen. Die Tabelle zeigt den aktuellen Dienst- und Autostart-Zustand. Neue Übergabe vorbereiten: ",
                            "There is no handover to confirm. The table shows current service and boot settings. To prepare a new handover, run: ")
                         + "sudo hotstone-login-setup --apply --request-openssh-switch")
    state = read_pending(PENDING)
    # A reboot or expired deadline must restore access even when the caller can
    # no longer establish a valid new HotStone session.
    if _expired(state):
        rollback()
        raise ValueError(tr("Das fünfminütige Bestätigungsfenster ist abgelaufen oder der Server wurde neu gestartet.",
                            "The five-minute confirmation window expired or the server rebooted."))
    who = session(state, Settings.load(ACTIVE), "confirm")
    if who == state["first"]:
        raise ValueError(tr("Öffne zur Bestätigung eine zweite neue HotStone-Verbindung.",
                            "Open a second fresh HotStone connection to confirm."))
    # The lock also serializes a concurrently fired rollback. A late confirmation
    # must not cancel an already due rollback.
    if _expired(state):
        rollback()
        raise ValueError(tr("Das fünfminütige Bestätigungsfenster ist abgelaufen.",
                            "The five-minute confirmation window expired."))
    if not _hotstone_ready(Settings.load(ACTIVE)):
        rollback()
        raise ValueError(tr("HotStone ist nicht aktiv und für Autostart eingeschaltet. OpenSSH wurde wiederhergestellt.",
                            "HotStone is not active and enabled at boot. OpenSSH recovery completed."))
    _verify_restore_targets(state)
    issues = unit_blockers(detect_ssh())
    if issues:
        rollback()
        raise ValueError(tr("OpenSSH wiederhergestellt. ", "OpenSSH restored. ") + " ".join(issues))
    for unit in OPENSSH:
        current = unit_state(unit)
        if current["active"] or current["enabled"] in ("enabled", "enabled-runtime"):
            rollback()
            raise ValueError(tr("{unit} wurde während der Übergabe erneut aktiviert. Der vorherige Zugang wurde wiederhergestellt.",
                                "{unit} was reactivated during handover. Previous access restored.").format(unit=unit))
    # Local executable/definition checks may take time. Recheck immediately before the
    # durable confirmation so a slow check cannot cancel an already due timer.
    if _expired(state):
        rollback()
        raise ValueError(tr("Das fünfminütige Bestätigungsfenster ist während der Prüfung abgelaufen.",
                            "The five-minute confirmation window expired during verification."))
    save(RESULT, {"outcome": "confirmed"})
    PENDING.unlink()
    ctl("stop", TIMER)
    ctl("disable", RESTORE)
    _say(tr("Neue HotStone-Verbindung bestätigt. Der OpenSSH-Netzwerkzugang ist deaktiviert.",
             "New HotStone connection confirmed. OpenSSH network access is disabled."))
    _diagnostic(status)
