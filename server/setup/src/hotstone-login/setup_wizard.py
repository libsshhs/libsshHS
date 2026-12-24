"""Nine-step installer: collect choices without mutating the server."""
from dataclasses import dataclass, replace
import errno
import ipaddress
import os
from pathlib import Path
import pwd
import shutil
import socket
import subprocess

from setup_config import ACTIVE, BANNER, CONFIG, SOCKET, Settings
from setup_system import ctl, unit_state
from setup_guidance import destination, key_script, remote_host
import setup_windows
from setup_i18n import get_language, tr
from setup_ui import Navigation
from setup_users import AccountPlan, has_admin, list_accounts, plan_existing, validate_plan
from setup_detection import OPENSSH_UNITS, detect_ssh, unit_blockers
from setup_account import public_key
from login_keys import fingerprint, check_login_mode

def bound(address, port):
    value = f"[{address}]:{port}" if ":" in address else f"{address}:{port}"
    listeners = ctl("show", SOCKET, "-p", "Listen", "--value", check=False).split()
    return value in listeners or (address == "::" and f"*:{port}" in listeners)


def local_addresses():
    return [ipaddress.ip_address(name.split("%")[0]) for name in
            subprocess.check_output(["hostname", "-I"], text=True).split()]


def available(address, port):
    ip = ipaddress.ip_address(address)
    if not 1 <= port <= 65535 or ip.is_multicast or "%" in address:
        raise ValueError(tr("Eine Serverschnittstelle und einen TCP-Port von 1 bis 65535 wählen.", "Choose a server interface and a TCP port from 1 to 65535."))
    # Preview 4 owns its listener in the service, with the old socket unit off.
    # A verified live PID/hash/endpoint acknowledgment proves that this is our
    # already bound endpoint; probing bind() would reject every same-port edit.
    from setup_service import managed_status
    managed = managed_status()
    if managed is not None and managed['port'] == port and ipaddress.ip_address(managed['address']) == ip:
        return
    if unit_state(SOCKET)["active"] and bound(address, port):
        return
    with socket.socket(socket.AF_INET6 if ip.version == 6 else socket.AF_INET) as probe:
        # Match systemd's listener when a recently closed connection is in TIME_WAIT.
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            probe.bind((address, port))
        except OSError as error:
            if error.errno != errno.EADDRINUSE or not ACTIVE.is_file():
                raise
            current = Settings.load(ACTIVE)
            before = ipaddress.ip_address(current.address)
            # A change from a specific address to a wildcard (or back) may
            # overlap our own socket. The real bind is covered by rollback.
            if (port != current.port or not (ip.is_unspecified or before.is_unspecified)
                    or not unit_state(SOCKET)["active"] or not bound(current.address, current.port)):
                raise
            probe.bind((address, 0))
            from setup_runtime import active
            if active():
                active().log(tr("Die neue Adresse überlappt den bestehenden HotStone-Port. Setup prüft sie vor dem Wechsel; bei einem Bindefehler wird der vorherige Listener wiederhergestellt.",
                                "The new address overlaps the existing HotStone port. Setup tests before switching and restores the previous listener if binding fails."))


def defaults():
    if CONFIG.is_file():
        return Settings.load(CONFIG)
    from setup_config import UNITS
    account = os.environ.get("SUDO_USER", "")
    if account == "root":
        account = ""
    address, port = "127.0.0.1", 2223
    current = os.environ.get("SSH_CONNECTION", "").split()
    if len(current) == 4:
        address = str(ipaddress.ip_address(current[2]))
    else:
        usable = [ip for ip in local_addresses() if not (ip.is_loopback or ip.is_link_local)]
        if len(usable) == 1:
            address = str(usable[0])
    account_conf = UNITS / "hotstone-login@.service.d/account.conf"
    listen_conf = UNITS / "hotstone-login.socket.d/listen.conf"
    if account_conf.is_file():
        for line in account_conf.read_text().splitlines():
            if line.startswith("User="):
                account = line[5:]
    if listen_conf.is_file():
        for line in listen_conf.read_text().splitlines():
            if line.startswith("ListenStream=") and line[13:]:
                host, _, number = line[13:].rpartition(":")
                address, port = host.strip("[]"), int(number)
    if not account:
        candidates = [entry.pw_name for entry in pwd.getpwall() if 1000 <= entry.pw_uid < 65534
                      and Path(entry.pw_shell).is_absolute() and Path(entry.pw_shell).name not in ("false", "nologin")]
        if len(candidates) == 1:
            account = candidates[0]
    key = Path(pwd.getpwnam(account).pw_dir) / ".config/hotstone-login/authorized_key.pub" if account else Path("/")
    existing = account_conf.exists() or ACTIVE.exists()
    return Settings(account, address, port, key, autostart=(
        any(unit_state(unit)["enabled"] == "enabled" for unit in ("hotstone-login.service", SOCKET)) if existing else True))


def openssh_state():
    return {unit: unit_state(unit) for unit in ("ssh.service", "ssh.socket")}


def access_guard(settings):
    """Protect an existing remote listener even when --apply bypasses the dialog."""
    if settings.autostart and not ipaddress.ip_address(settings.address).is_loopback:
        return
    if not ACTIVE.exists() or ipaddress.ip_address(Settings.load(ACTIVE).address).is_loopback:
        return
    if not any(unit_state(unit)["enabled"] == "enabled" for unit in ("hotstone-login.service", SOCKET)):
        return
    from setup_recovery_package import require_independent_access
    try:
        require_independent_access(action='disable remote access or autostart')
    except (OSError, RuntimeError) as error:
        raise ValueError(tr("Damit würde der letzte eingerichtete SSH-Zugang beim Serverstart entfallen. HotStone mit erreichbarer Adresse und Autostart beibehalten oder zuvor einen unabhängigen, getesteten OpenSSH-Zugang mit Autostart wiederherstellen.",
                            "This would remove the last configured remote SSH listener at boot. Keep HotStone reachable with autostart enabled, or first restore and test an independent OpenSSH login with boot enabled.")) from error


def handover_ready(settings):
    if not settings.autostart or ipaddress.ip_address(settings.address).is_loopback:
        raise ValueError(tr("Der OpenSSH-Wechsel benötigt HotStone-Autostart und eine erreichbare Schnittstelle.", "OpenSSH handover requires HotStone autostart and a remotely reachable interface."))
    if not any(s["active"] or s["enabled"] in ("enabled", "enabled-runtime") for s in openssh_state().values()):
        raise ValueError(tr("Debian OpenSSH ist bereits deaktiviert. Kein Wechsel erforderlich.", "Debian OpenSSH is already off. No handover is needed."))
    if not shutil.which("sudo"):
        raise ValueError(tr("Der Wechsel benötigt sudo. OpenSSH beibehalten und sudo vor einem erneuten Versuch einrichten.", "This handover requires sudo. Keep OpenSSH and configure sudo before trying again."))
    # sudo cannot resolve a command that the initial installation has yet to install.
    # Check for any privileges first. Recheck both exact commands before arming.
    binary = "/usr/bin/hotstone-login-setup"
    actions = ("--switch-openssh", "--confirm") if Path(binary).exists() else ("",)
    for action in actions:
        command = ["--", binary, action] if action else []
        check = subprocess.run(["sudo", "-n", "-l", "-U", settings.user, *command],
                               capture_output=True, timeout=15)
        if check.returncode:
            raise ValueError(tr(f"sudo bestätigt keine Berechtigung für {settings.user}: hotstone-login-setup {action}. OpenSSH beibehalten. In der Serverkonsole sudo -l -U {settings.user} prüfen und beide Wechselbefehle ausdrücklich erlauben.",
                                f"sudo did not confirm permission for {settings.user}: hotstone-login-setup {action}. Keep OpenSSH. Check sudo -l -U {settings.user} in the server console and explicitly permit both handover commands."))


@dataclass
class Draft:
    settings: Settings
    account: AccountPlan | None = None
    source: str = ""
    comparison: dict | None = None
    detection: dict | None = None

    def clear_secret(self):
        if self.account:
            self.account.password = None


def language_step(ui, preferred="en"):
    ui.page(1, "Sprache / Language", [
        "Willkommen bei HotStone. / Welcome to HotStone.",
        "Bitte wähle deine Sprache. / Please choose your language.",
        "F1 startet nur das Setup neu. / F1 restarts setup only."])
    language = ui.choose([("1", "Deutsch"), ("2", "English")],
                         label="Sprache / Language", default="1" if preferred == "de" else "2",
                         allow_back=False, allow_restart=False,
                         help_text="1 Deutsch · 2 English\nEsc: Abbrechen / Cancel")
    ui.set_language("de" if language == "1" else "en")
    return get_language()


def account_step(ui, draft):
    old = draft.settings
    entries = list_accounts()
    names = [e["name"] for e in entries]
    ui.page(2, tr("Anmeldekonto wählen", "Choose your Linux login account"), [
        tr("1. Das Setup läuft als root. Wähle dein Konto für spätere Anmeldungen.",
           "1. Setup runs as root to install HotStone on the server."),
        tr("   Für SSH ist ein eigenes Linux-Konto erforderlich.",
           "   For later SSH logins, choose a separate Linux account. Root is excluded."),
        "",
        tr("2. Vorhandene Konten", "2. Existing Linux accounts") + "    " + (", ".join(names) or "-"),
        tr("   Mit den Pfeiltasten wählen und Enter drücken.",
           "   In Window A, use Up or Down to select an option and press Enter."),
        tr("   Ein neues Konto wird erst in Schritt 6 angelegt.",
           "   A new account gets a home directory and Bash in Step 6."),
    ])
    options = [("1", tr("Neues Linux-Konto anlegen", "Create a new Linux account"))]
    if names:
        options.append(("2", tr("Vorhandenes Konto verwenden", "Use an existing Linux account")))
    suggested = "2" if old.user in names and not (draft.account and draft.account.create) else "1"
    mode = ui.choose(options, default=suggested, help_text=tr(
        "Der Benutzer erhält eine eigene Home-Struktur und Bash. SSH meldet sich mit deinem öffentlichen Schlüssel an.\n"
        "Ein neues Konto ohne Administratorrechte erhält kein Passwort; die lokale Passwortanmeldung bleibt gesperrt.",
        "The user gets a home directory and Bash. SSH authenticates with your public key.\n"
        "A new account without administrator access has no password; local password login remains locked."))
    if mode == "2":
        ui.page(2, tr("Vorhandenen Benutzer wählen", "Choose an existing user"), [
            tr("Verfügbare Benutzer: ", "Available users: ") + (", ".join(e["name"] for e in entries) or "—"),
            tr("Bestehende Passwörter und Berechtigungen bleiben erhalten.",
               "1. In Window A enter a name from this list and press Enter."),
            tr("   Die Berechtigungen folgen im nächsten Dialog.",
               "2. Your existing password stays the same. Check the permissions next.")])
    else:
        ui.page(2, tr("Neues Linux-Konto", "Name the new Linux account"), [
            tr("1. Gib in Fenster A einen freien Namen mit Kleinbuchstaben ein.",
               "1. In Window A, type an unused name in lowercase, for example thomo."),
            tr("2. Drücke Enter zur Prüfung. Es wird noch kein Konto angelegt.",
               "2. Press Enter to check the name. Setup will wait until Step 6 to create it."),
        ])
    suggestion = ((old.user if old.user in names else names[0]) if mode == "2"
                  else old.user if draft.account and draft.account.create else "")
    while True:
        name = ui.ask(tr("Benutzername", "Username"), suggestion,
                      max_length=32).strip()
        try:
            plan = AccountPlan(name, create=True) if mode == "1" else plan_existing(name)
            validate_plan(plan)
            break
        except (ValueError, RuntimeError) as error:
            ui.notice(str(error))
    if plan.create or not plan.admin:
        ui.page(2, tr("Administratorrechte für ", "Choose permissions for ") + name, [
            tr("1. sudo erlaubt vollständige Systemänderungen auf diesem Server.",
               "1. Full sudo access lets this account administer the entire server."),
            tr("   Für den geschützten Wechsel von OpenSSH sind sudo-Rechte nötig.",
               "   The protected switch from OpenSSH requires sudo permissions."),
            "",
            tr("2. In Fenster A Ja nur bei Bedarf wählen und Enter drücken.",
               "2. In Window A, select Yes only if needed. Press Enter to continue."),
            (tr("   Ohne sudo bleibt das neue Konto für Passwortanmeldungen gesperrt.",
                "   Without sudo the new account has no local password. Use your SSH key.")
             if plan.create else tr("   Dein bisheriges Passwort bleibt unverändert.",
                                    "   Setup keeps the existing Linux password and sudo rules.")),
        ])
    if plan.create:
        plan.admin = ui.yes(tr("Diesem Benutzer Administratorrechte mit sudo geben?",
                              "Give this user administrator access with sudo?"),
                            default=bool(draft.account and draft.account.name == name and draft.account.admin),
                            help_text=tr("sudo erlaubt Systemänderungen. Für das spätere Deaktivieren von OpenSSH ist ein administrativer HotStone-Zugang erforderlich.",
                                         "sudo permits system changes. Deactivating OpenSSH later requires an administrative HotStone login."))
        if plan.admin:
            ui.page(2, tr("Linux-Passwort für ", "Set the Linux password for ") + name, [
                tr("1. Gib in Fenster A mindestens 12 Zeichen ein und drücke Enter.",
                   "1. In Window A, enter at least 12 characters. Press Enter."),
                tr("2. Wiederhole das Passwort für sudo und drücke Enter.",
                   "2. Repeat this Linux password and press Enter. You need it for sudo."),
                tr("   Die Eingabe ist verdeckt. Die SSH-Passphrase bleibt auf dem PC.",
                   "   Input is hidden. Your separate SSH passphrase stays on the PC."),
            ])
            while True:
                first = ui.ask(tr("Neues Passwort für sudo (mindestens 12 Zeichen)", "New Linux password"), secret=True, max_length=4096)
                second = ui.ask(tr("Passwort wiederholen", "Repeat password"), secret=True, max_length=4096)
                if 12 <= len(first) <= 4096 and first == second and not any(ch in first for ch in "\r\n\0"):
                    plan.password = first
                    first = second = ""
                    break
                first = second = ""
                ui.notice(tr("Die Passwörter müssen übereinstimmen und mindestens 12 Zeichen lang sein.",
                             "Passwords must match and contain at least 12 characters."))
    elif not plan.admin:
        plan.admin = ui.yes(tr("Zusätzlich volle Administratorrechte über die sudo-Gruppe vergeben?",
                              "Also grant full administrator access through the sudo group?"), False,
                            help_text=tr("Nur mit ausdrücklicher Auswahl. Ein vorhandenes Kontopasswort wird hier nicht gesetzt oder geändert. Eigene sudoers-Regeln werden beibehalten.",
                                         "Only if explicitly selected. An existing account password is not set or changed here. Custom sudoers rules are preserved."))
    validate_plan(plan)
    account = None if plan.create else pwd.getpwnam(name)
    home = Path("/home") / name if plan.create else Path(account.pw_dir)
    key = old.authorized_key if name == old.user and old.authorized_key != Path("/") else home / ".config/hotstone-login/authorized_key.pub"
    if draft.account:
        draft.account.password = None
    if name != old.user:
        draft.source, draft.comparison = "", None
    draft.account = plan
    draft.settings = replace(old, user=name, authorized_key=key, language=get_language())


def suggested_port(address, requested):
    """Use the saved listener or the first free candidate; never move OpenSSH."""
    for candidate in dict.fromkeys([requested, *range(2223, 2244)]):
        try:
            available(address, candidate)
            return candidate
        except (OSError, ValueError):
            continue
    return requested


def network_step(ui, draft):
    old = draft.settings
    addresses = local_addresses()
    address_lines = [
        tr("1. Erkannte Serveradressen", "1. Addresses detected on this server") + "    " + (", ".join(map(str, addresses)) or "-"),
        tr("   Enter übernimmt den Vorschlag. Alternativ eine lokale Server-IP wählen.",
           "   In Window A, press Enter to accept a detected IP or type a server IP."),
        tr("   0.0.0.0 bindet alle IPv4-Schnittstellen. 127.0.0.1 ist nur lokal.",
           "   0.0.0.0 listens on all IPv4 interfaces. 127.0.0.1 is local only."),
        tr("   :: bindet IPv6 und, falls unterstützt, IPv4.",
           "   :: listens on IPv6 and on IPv4 where supported."),
        "",
        tr("2. Einen freien Port wählen und Enter drücken. OpenSSH bleibt unverändert.",
           "2. Press Enter. The next page asks for a TCP port. OpenSSH keeps its port."),
        tr("   Die Firewall wird nicht geändert.", "   Setup leaves the firewall and router unchanged."),
    ]
    suggestion = old.address
    if ipaddress.ip_address(suggestion).is_loopback and not CONFIG.exists():
        usable = [ip for ip in addresses if not (ip.is_loopback or ip.is_link_local or ip.is_unspecified)]
        ipv4 = [ip for ip in usable if ip.version == 4]
        suggestion = str(ipv4[0]) if len(ipv4) == 1 else str(usable[0]) if len(usable) == 1 else ""
    issue = ""
    while True:
        ui.page(3, tr("Adresse und Port", "Choose a server address and port"),
                address_lines + ([issue] if issue else []))
        try:
            address = str(ipaddress.ip_address(ui.ask(tr("Lauschadresse auf dem Server", "Listen address on this server"), suggestion)))
            ui.page(3, tr("Port wählen", "Choose the HotStone port"), [
                f"   IP    {address}",
                tr("1. In Fenster A einen freien TCP-Port wählen.",
                   "1. Stay in A. Press Enter to use the suggested free TCP port."),
                tr("2. Alternativ eine andere Portnummer eingeben und Enter drücken.",
                   "2. For another port type its number and press Enter."),
                tr("   Den bisherigen SSH-Port frei lassen.",
                   "   Leave the existing SSH port alone. Setup checks the new port now."),
            ])
            port = int(ui.ask(tr("HotStone-Port", "HotStone port"), str(suggested_port(address, old.port)), max_length=5))
            available(address, port)
            settings = replace(old, address=address, port=port)
            access_guard(settings)
            break
        except (OSError, ValueError) as error:
            issue = tr("Adresse oder Port nicht verfügbar: ", "[STOP] Address or port unavailable. ") + str(error)
            ui.notice(issue)
    public = ""
    if not ipaddress.ip_address(address).is_loopback:
        ui.page(3, tr("Verbindungsziel für deinen PC", "Where will your PC connect?"), [
            tr("1. Serveradresse und Port geprüft.", "1. Server address and port checked."),
            f"   [OK] {address}      TCP {port}",
            tr("   0.0.0.0 und :: sind keine Verbindungsziele.",
               "   0.0.0.0 and :: listen on multiple interfaces. Your PC needs a target."),
            "",
            tr("2. In A die vom PC erreichbare IP oder den DNS-Namen eingeben.",
               "2. In A, enter the server IP or DNS name your PC can reach."),
            tr("   Ohne Benutzer und Port, z. B. server.example.org. Enter prüft das Format.",
               "   Example    server.example.org    Leave out the username and port."),
            tr("3. Port in Firewall und Router prüfen. Schritt 7 testet die Verbindung.",
               f"3. Press Enter to check the format. Allow TCP {port} through your firewall."),
            tr("   Das Setup ändert keine Netzwerkregeln.", "   Check port forwarding if needed. Step 7 tests the real connection."),
        ])
        while True:
            try:
                public = destination(ui.ask(tr("Vom lokalen Rechner erreichbare Adresse / DNS", "PC destination (IP or DNS)"),
                                            old.destination or remote_host(settings), help_text=tr(
                    "Hinter einem Router: öffentliche IP oder DNS. Der gewählte TCP-Port muss zum Server weitergeleitet und in der Firewall freigegeben sein. Die Firewall wird hier nicht verändert.",
                    "Behind a router: public IP or DNS. The selected TCP port must be forwarded to the server and permitted by the firewall. Setup does not change firewall rules.")))
                break
            except ValueError as error:
                ui.notice(str(error))
    draft.settings = replace(settings, destination=public)


def key_step(ui, draft, inspect):
    settings = draft.settings
    ui.page(4, tr("Dein lokaler Rechner", "Your local computer"), [
        tr("Welches Betriebssystem nutzt du auf dem Rechner, von dem du dich verbinden möchtest?",
           "1. In Window A, choose your PC operating system and press Enter."),
        tr("Gemeint ist dein PC – der Server bleibt Linux.", "   Choose Windows for PowerShell, regardless of your SSH client."),
        tr("Bitte ausdrücklich auswählen. Es ist kein Betriebssystem vorausgewählt.",
           "2. Stay in A for now. Setup will tell you when to open Window B.")])
    platform = ui.choose([("1", "Windows / PowerShell"), ("2", "Linux / Terminal"), ("3", "macOS / Terminal")], default=None)
    settings = replace(settings, terminal={"1": "windows", "2": "linux", "3": "macos"}[platform])
    draft.settings = settings
    windows_ready = False
    retry_reason = ""
    while True:
        ui.page(4, tr("Anmeldeschlüssel", "Login key"), ([retry_reason, ""] if retry_reason else []) + [
            tr("Der private Schlüssel und seine Passphrase bleiben auf deinem lokalen Rechner.",
               "1. Keep the private key and its passphrase on this PC."),
            tr("Öffne dort ein zweites Terminal. Dieses Serverfenster bleibt geöffnet.",
               "2. In A choose your login method. USB options require Windows."),
            tr("   Drücke Enter und warte auf die nächste Anleitung.",
               "   Press Enter. Wait for the instructions for your PC.")])
        windows = settings.terminal == "windows"
        choices = [("1", tr("Neuer Ed25519-Schlüssel auf meinem Rechner", "New Ed25519 file on this PC")),
                   ("2", tr("Vorhandener Ed25519-Schlüssel", "Existing Ed25519 file on this PC"))]
        if windows:
            choices += [("3", tr("FIDO2-USB-Schlüssel einrichten / PIN + Berührung",
                                  "Set up a FIDO2 USB key / PIN + touch")),
                        ("4", tr("Vorhandener HotStone-FIDO2-Schlüssel / PIN + Berührung",
                                  "Existing HotStone FIDO2 key / PIN + touch"))]
        default = None
        if (not draft.account.create and Path(settings.authorized_key).is_file()
                and (windows or not settings.require_fido2)):
            default = str(len(choices) + 1)
            choices.append((default, tr("Bisherigen HotStone-Schlüssel beibehalten", "Keep the current login key")
                            + (" / FIDO2" if settings.require_fido2 else " / Ed25519")))
        source = ""
        mode = ui.choose(choices, default=default)
        keep = mode == default
        fido2 = settings.require_fido2 if keep else mode in ("3", "4")
        retry_reason = ""
        if settings.terminal == "windows":
            if not windows_ready:
                setup_windows.prepare_session(ui)
                windows_ready = True
            page = ("keep-sk" if fido2 else "3") if keep else {"3": "new-sk", "4": "existing-sk"}.get(mode, mode)
            source = setup_windows.key_page(ui, page)
            if fido2 and not keep:
                while source.upper() not in ("R", "M"):
                    try:
                        selected = public_key(source.encode())
                        check_login_mode(selected, True)
                        break
                    except ValueError:
                        source = setup_windows.retry_fido_paste(ui, source)
                if source.upper() == "M":
                    continue
            if source.upper() == "R":
                windows_ready = False
                retry_reason = ("Reopen PowerShell. Choose 4 if you already made your FIDO2 key." if fido2 else
                                "Reopen PowerShell. Choose 2 if you have already made your key.")
                continue
        elif not keep:
            ui.log_view(key_script(settings.terminal, mode == "1"),
                        tr("Fenster A    P für Kopieransicht", "Window A    Press P to show the block for copying"), syntax=True)
            ui.page(4, tr("Öffentlichen Schlüssel einfügen", "Transfer your public key"), [
                tr("1. Füge den Block auf deinem PC in Terminal B ein und drücke Enter.",
                   "1. On your PC, paste the complete block in Terminal B. Press Enter."),
                tr("2. Folge den Anweisungen. Kopiere die ganze Zeile mit ssh-ed25519.",
                   "2. Follow the prompts. Copy the full line starting with ssh-ed25519."),
                tr("3. Füge sie hier in Fenster A ein und drücke Enter. Eingabe verdeckt.",
                   "3. In Window A, paste it below and press Enter. Input is hidden."),
                tr("4. Vergleiche danach den Fingerabdruck. Der private Schlüssel bleibt lokal.",
                   "4. Compare the fingerprints next. Keep your private key on this PC.")])
            source = ui.ask(tr("Öffentliche Zeile ssh-ed25519 … einfügen", "Paste the public ssh-ed25519 … line"),
                            secret=True, max_length=16384,
                            help_text=tr("Nur die vollständige öffentliche .pub-Zeile. Die Eingabe ist vorsorglich verborgen, damit ein versehentlich eingefügter privater Schlüssel nicht angezeigt wird.",
                                         "Only the complete public .pub line. Input is hidden so an accidentally pasted private key is not displayed.")).strip()
        try:
            if not keep and not source:
                raise ValueError("Missing public key.")
            if not keep and not fido2:
                selected = public_key(source.encode())
                check_login_mode(selected, False)
            if draft.account.create:
                comparison = {"client": fingerprint(selected), "previous": ""}
            else:
                comparison = inspect(pwd.getpwnam(settings.user), settings, source)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            source = ""
            retry_reason = tr("Bitte den öffentlichen Ed25519-Schlüssel erneut prüfen.",
                              "[STOP] Key check failed. Choose 2 to retry with your existing PC key.")
            if fido2:
                retry_reason = "[STOP] Server account key check failed. Check account access and the saved key."
            ui.notice(retry_reason)
            continue
        verification = [
            tr("Fingerabdruck des Anmeldeschlüssels:", "Login key fingerprint:"), comparison["client"],
            tr("Vergleiche ihn vollständig mit der Ausgabe auf deinem lokalen Rechner.",
               "Compare the entire fingerprint with the output on your local computer.")]
        if settings.terminal == "windows":
            verification = setup_windows.fingerprint_lines(settings.user, comparison["client"])
        ui.page(4, tr("Schlüssel prüfen", "Verify the key"), verification)
        if not ui.yes(tr("Stimmt der vollständige Fingerabdruck überein?", "Does the entire fingerprint match?"), False):
            retry_reason = tr("Schlüssel noch nicht bestätigt.", "Fingerprint unconfirmed. Select the key again. No changes were made.")
            continue
        if comparison.get("previous") and comparison["previous"] != comparison["client"]:
            ui.page(4, tr("Anmeldeschlüssel ersetzen", "Replace the login key"), [
                tr("Bisheriger Fingerabdruck: ", "Previous fingerprint: ") + comparison["previous"],
                tr("Neue Anmeldungen verwenden anschließend den neu ausgewählten Schlüssel.",
                   "New logins will then use the newly selected key.")])
            if not ui.yes(tr("Den bisherigen Schlüssel ersetzen?", "Replace the previous key?"), False):
                continue
        if settings.require_fido2 and not fido2:
            ui.page(4, "Change login protection", [
                "1. In A check your choice. This change removes the FIDO2 requirement.",
                "2. Press Enter to go back. Choose Yes only to use a software key."])
            if not ui.yes("Remove required FIDO2 verification?", False):
                continue
        draft.settings = replace(settings, require_fido2=fido2,
                                 auth_timeout=max(90, settings.auth_timeout) if fido2 else settings.auth_timeout)
        draft.source, draft.comparison = source, comparison
        return


def switch_blockers(detection):
    issues = unit_blockers(detection)
    if not any(s.get("name") in OPENSSH_UNITS and s.get("software") == "OpenSSH"
               and (s.get("active") or s.get("enabled")) for s in detection.get("services", [])):
        issues.append(tr("Kein aktiver oder für den Start aktivierter OpenSSH-Netzwerkdienst erkannt.",
                         "No active or enabled OpenSSH network service was detected."))
    session = detection.get("session_software")
    if session != "console" and (session not in ("OpenSSH", "HotStone") or detection.get("confidence") != "high"):
        issues.append(tr("Sitzung nicht eindeutig erkannt. Starte die Einrichtung direkt in einer SSH-Sitzung oder an der Serverkonsole.",
                         "Could not verify this session. Start setup directly in an SSH session or at the server console."))
    return issues


def switch_supported(detection):
    return not switch_blockers(detection)


def service_step(ui, draft):
    settings = draft.settings
    found = draft.detection = detect_ssh()
    issues = switch_blockers(found)
    lacks_admin = draft.account.create and not draft.account.admin
    if lacks_admin:
        issues.insert(0, tr(f"{settings.user} hat keine sudo-Rechte. F2 führt zu Schritt 2.",
                            f"{settings.user} has no sudo permissions. Press F2 to review Step 2."))
    elif not settings.destination or ipaddress.ip_address(settings.address).is_loopback:
        issues.insert(0, tr("Keine Verbindung vom PC möglich. Netzwerk in Schritt 3 prüfen.",
                            "This listener is local only. Check the address in Step 3."))
    elif not issues and not draft.account.create and not (draft.account.admin and not has_admin(settings.user)):
        try:
            handover_ready(replace(settings, autostart=True))
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            issues.append(str(error))
    current = found.get("session_software", "unknown")
    details = [
        tr("1. Zugang in Fenster A prüfen", "1. Check your current access in Window A") + f"    {current}    HotStone TCP {settings.port}",
        tr("   Alle Einstellungen bleiben änderbar. Die sshd_config bleibt unverändert.",
           "   All settings can be changed later. The sshd_config stays unchanged."),
    ]
    if issues:
        details.extend(["", tr("Option 1 ist gesperrt. OpenSSH bleibt unverändert.",
                               "Option 1 is unavailable. OpenSSH will stay as it is."), *issues, "",
                        tr("2. Enter behält den Zugang bei. F3 zeigt die Prüfdetails.",
                           "2. Press Enter to keep existing access. F3 shows the individual checks.")])
    else:
        details.extend([
            tr("   [OK] Geschützter Wechsel möglich.", "   [OK] A protected switch is available."),
            "",
            tr("2. Wähle mit den Pfeiltasten und bestätige mit Enter.",
               "2. Use Up or Down to select a plan. Press Enter to continue."),
            tr("   Option 1 bereitet nur den Wechsel in Schritt 8 vor.",
               "   Option 1 prepares a switch. OpenSSH stays installed."),
            tr("   Der Wechsel beginnt erst in Schritt 8 über eine neue Anmeldung.",
               "   Only a fresh HotStone login can start the switch in Step 8."),
            tr("   Option 2 lässt den bisherigen Zugang unverändert.",
               "   Option 2 keeps your current SSH settings."),
            "",
            tr("HotStone unterstützt ein Konto. Nutzer, Tunnel und geplante Jobs prüfen.",
               "HotStone serves one account. Check other users, tunnels and scheduled jobs."),
            tr("Noch kein Dienst gestoppt. Keine Frist gestartet.",
               "No service has stopped. No countdown has started.")])
        if any(s.get("preserved") == "local-unix" for s in found.get("services", [])):
            details.append(tr("Der lokale Unix-Socket bleibt erhalten.", "The local Unix socket stays available."))
    ui.page(5, tr("OpenSSH-Zugang", "Plan your OpenSSH access"), details)
    help_text = tr("F3 zeigt die Hilfe. Erkennung anhand laufender Prozesse und systemd-Dienste.\n"
                   "HotStone bietet derzeit einen konfigurierten Linux-Benutzer mit Ed25519- oder FIDO2-Anmeldung.\n"
                   "Vor dem Deaktivieren von OpenSSH müssen weitere Nutzer, Automationen und Tunnel berücksichtigt werden.\n"
                   "Für alleinigen Fernzugang empfehlen wir ausdrücklich [security].admin_networks in server.toml.\n"
                   "Die Liste reserviert zwei Anmeldeplätze für bekannte Netze, auch bei unbekannten Nachbarn im selben IPv6-Netz.\n"
                   "source_ipv6_prefix_length steuert die IPv6-Quellgruppen (Standard 48; 1 bis 128).\n"
                   "Die Liste ersetzt weder die Schlüsselprüfung noch die Firewall; sie wird nicht automatisch befüllt.",
                   "F3 shows help. Detection uses running processes and systemd services.\n"
                   "HotStone currently serves one configured Linux user with Ed25519 or FIDO2 authentication.\n"
                   "Before deactivating OpenSSH, account for other users, automations and tunnels.\n"
                   "For sole remote access, explicitly configure [security].admin_networks in server.toml.\n"
                   "The list reserves two admission slots for known networks, even with unknown neighbors in the same IPv6 network.\n"
                   "source_ipv6_prefix_length controls IPv6 source groups (default 48; 1 to 128).\n"
                   "This list replaces neither key authentication nor the firewall; it is never filled automatically.")
    checks = [found.get("explanation", ""), *issues]
    for unit in found.get("services", []):
        checks.append("  ".join(str(unit.get(key, "")) for key in ("name", "active_state", "enabled_state", "reason")))
    options = [("2", tr("Vorhandenen SSH-Zugang beibehalten", "Keep current SSH access"))]
    if not issues:
        options.insert(0, ("1", tr("Wechsel zu HotStone in Schritt 8 vorbereiten",
                                  "Prepare a switch to HotStone in Step 8")))
    elif lacks_admin:
        ui.notice(tr("F2 führt zu den Rechten.", "F2 returns to account permissions."))
    try:
        choice = ui.choose(options, default="2", help_text="\n".join(checks) + "\n\n" + help_text,
                           enter_label=tr("Beibehalten", "Keep access") if issues else None)
    except Navigation as nav:
        if nav.action == "back" and lacks_admin:
            nav.review_account = True
        raise
    policy = "deactivate" if choice == "1" and not issues else "keep-active"
    if getattr(ui, "_screen", False):
        service_options(ui, draft, policy)
        return
    ui.page(5, tr("Dienste", "Configure HotStone"), [
        tr("1. Wähle SFTP und Banner in Fenster A und drücke jeweils Enter.",
           "1. In Window A, choose SFTP and the login banner. Press Enter after each."),
        tr("2. Der Wechsel setzt Autostart voraus.",
           "2. Switching requires HotStone to start at boot.")])
    sftp = ui.yes(tr("Eingebautes SFTP-Subsystem aktivieren?", "Enable the built-in SFTP subsystem?"), settings.sftp,
                  help_text=tr("Dieser Schalter steuert das eingebaute Subsystem. Mit dem vollständigen Shellzugang sind Dateiübertragungen über andere Befehle weiterhin möglich.",
                               "This switch controls the built-in subsystem. Full shell access still permits file transfers through other commands."))
    show_banner = ui.yes(tr("Begrüßungsbanner nach der Anmeldung anzeigen?", "Show the welcome banner after login?"), bool(settings.banner))
    banner = (settings.banner or str(BANNER)) if show_banner else ""
    if show_banner and ui.yes(tr("Eigene Bannervorlage verwenden?", "Use a custom banner template?"), False):
        while True:
            banner = ui.ask(tr("Absoluter Pfad zur ASCII-Bannervorlage", "Absolute path to the ASCII banner template"), banner)
            if Path(banner).is_absolute() and banner.isprintable():
                break
            ui.notice(tr("Bitte einen absoluten Dateipfad angeben.", "Please enter an absolute file path."))
    if policy == "deactivate":
        boot = True
        ui.notice(tr("HotStone-Autostart bleibt für den abgesicherten Wechsel eingeschaltet.",
                     "HotStone autostart stays enabled for the protected handover."))
    else:
        while True:
            boot = ui.yes(tr("HotStone beim Serverstart automatisch starten?", "Start HotStone automatically when the server boots?"), settings.autostart)
            try:
                access_guard(replace(settings, autostart=boot))
                break
            except ValueError as error:
                ui.notice(str(error))
    draft.settings = replace(settings, sftp=sftp, banner=banner, autostart=boot, ssh_policy=policy)


def service_options(ui, draft, policy):
    settings = draft.settings
    locked = policy == "deactivate"
    values = [int(settings.sftp), (1 if settings.banner == str(BANNER) else 2 if settings.banner else 0),
              int(locked or settings.autostart)]
    yes_no = (tr("Aus", "Off"), tr("Ein", "On"))
    legends = (yes_no, (yes_no[0], tr("HotStone-Standard", "HotStone default"), tr("Eigene Datei", "Custom file")), yes_no)
    labels = (tr("Dateitransfer (SFTP)", "File transfer (SFTP)"), tr("Anmeldebanner", "Login banner"),
              tr("Autostart", "Start HotStone at boot"))

    def rows():
        return [(str(i + 1), f"{labels[i]:<27} {legends[i][v]}" +
                 (tr("  [erforderlich]", "  [required for the switch]") if locked and i == 2 else ""))
                for i, v in enumerate(values)]

    def rotate(key, delta):
        index = int(key) - 1
        if not (locked and index == 2):
            values[index] = (values[index] + delta) % len(legends[index])
        return rows()

    while True:
        ui.page(5, tr("Dienste auswählen", "Configure HotStone"), [
            tr("1. In Fenster A mit Auf/Ab auswählen, mit Links/Rechts ändern.",
               "1. In Window A, use Up and Down to select a setting."),
            tr("2. Enter übernimmt die Einstellungen zur Prüfung.",
               "2. Use Left and Right to change it. Press Enter to review."),
            "",
            tr("   SFTP ermöglicht Dateitransfer. Die Shell bleibt auch ohne SFTP aktiv.",
               "   SFTP supports tools such as WinSCP. Turning it off keeps shell access."),
            tr("   Das Banner erscheint einmal nach einer interaktiven Anmeldung.",
               "   The banner appears once after an interactive login."),
            tr("   Autostart startet HotStone nach einem Neustart des Servers.",
               "   Start at boot lets HotStone accept logins after a server restart."),
        ])
        ui.settings_menu(rows(), rotate, tr("Der Wechsel benötigt Autostart. F2 geht zurück.",
                                            "A protected switch requires autostart. F2 goes back."))
        banner = str(BANNER) if values[1] else ""
        if values[1] == 2:
            ui.page(5, tr("Eigene Bannervorlage", "Use a custom banner"), [
                tr("1. Absoluten Pfad einer lesbaren ASCII-Datei auf dem Server eingeben.",
                   "1. In Window A, type the absolute path to an ASCII file on the server."),
                tr("2. Enter bestätigt. Die Datei wird in Schritt 6 geprüft.",
                   "2. Press Enter. Step 6 checks the file before activation.")])
            banner = ui.ask(tr("Pfad", "Server file"), settings.banner if settings.banner != str(BANNER) else "")
            if not Path(banner).is_absolute() or not banner.isprintable():
                ui.notice(tr("Absoluten Pfad angeben.", "Enter an absolute path on this server."))
                continue
        proposed = replace(settings, sftp=bool(values[0]), banner=banner, autostart=bool(values[2]), ssh_policy=policy)
        try:
            access_guard(proposed)
        except ValueError as error:
            ui.log_view(str(error), tr("Zugang schützen", "Keep a working login"))
            continue
        draft.settings = proposed
        return


def review_step(ui, draft, force_check=False):
    settings, account = draft.settings, draft.account
    change_admin = account.admin and (account.create or not has_admin(account.name))
    on = lambda value: tr("Ein", "On") if value else tr("Aus", "Off")
    banner = (tr("Standard", "HotStone default") if settings.banner == str(BANNER) else
              settings.banner or tr("Aus", "Off"))
    privileges = (tr("sudo hinzufügen", "grant full sudo") if change_admin else
                  tr("ohne sudo", "no sudo") if account.create else tr("Rechte beibehalten", "keep permissions"))
    lines = [
        tr("1. Prüfe vor der Freigabe alle Änderungen in Fenster A.",
           "1. In Window A, check every item before you approve it."),
        f"   Linux           {settings.user}   " + (tr("neu", "new") if account.create else tr("vorhanden", "existing")) + " / " + privileges,
        f"   HotStone        {settings.address}    TCP {settings.port}",
        "   PC              " + (settings.destination or tr("nur lokal", "local only")) + " / " + settings.terminal,
        (tr("   Anmeldeschlüssel  FIDO2 / PIN + Berührung", "   Login key       FIDO2 / PIN + touch")
         if settings.require_fido2 else tr("   Anmeldeschlüssel  Ed25519", "   Login key       Ed25519")),
        "   " + draft.comparison["client"],
        "   SFTP            " + on(settings.sftp) + "     " + tr("Autostart", "Start at boot") + "    " + on(settings.autostart),
        "   Banner          " + banner,
        "   OpenSSH         " + (tr("Wechsel nur vorbereiten", "Prepare switch only. Existing access stays.") if settings.ssh_policy == "deactivate" else tr("unverändert", "Keep current access.")),
        "",
        tr("2. Nach dem Anmeldetest startet HotStone. Ein Wort eingeben, dann Enter.",
           "2. HotStone starts only after a login test. Type one word, then Enter."), "",
    ]
    if force_check and (account.create or change_admin):
        raise ValueError(tr("--check benötigt einen vorhandenen Benutzer ohne geplante Rechteänderung. Bitte mit F2 zurückgehen oder das Setup ohne --check starten.",
                            "--check requires an existing user without a planned permission change. Go back with F2 or run setup without --check."))
    allowed_check = not (account.create or change_admin)
    if not force_check:
        lines.append(tr("[A | Setup]  INSTALL    Änderungen übernehmen und prüfen", "[A | Setup]  INSTALL    Apply these changes and run the checks"))
    if allowed_check:
        lines.append(tr("[A | Setup]  CHECK      Ohne Aktivierung prüfen", "[A | Setup]  CHECK      Test without activation"))
    lines.append(tr("[A | Setup]  EDIT       Schritt zum Bearbeiten auswählen", "[A | Setup]  EDIT       Return to a step and edit your choices"))
    if not allowed_check or force_check:
        lines.append("")
    lines.append(tr("   Beide Fenster offen lassen und die Prüfung abwarten.",
                    "   Keep both windows open. Wait in A while the checks run."))
    ui.page(6, tr("Auswahl prüfen", "Review the installation"), lines)
    while True:
        answer = ui.ask(tr("Bestätigung", "Your choice"), max_length=12,
                        help_text=tr("OpenSSH bleibt bis zur gesonderten Bestätigung des Wechsels verfügbar.",
                                     "Step 6 checks packages, account, keys and a real Linux session. OpenSSH stays available until a separate switch in Step 8."))
        if answer == "INSTALL" and not force_check:
            return "apply"
        if answer == "CHECK" and allowed_check:
            return "check"
        if answer == "EDIT":
            return "edit"
        ui.notice(tr("Bitte einen der angezeigten Begriffe vollständig eingeben.",
                     "Type one of the uppercase words shown above. No changes were made."))


def dialog(ui, old, inspect, force_check=False):
    """A deterministic page loop; F2 retains completed values, F1 discards the draft."""
    draft = Draft(replace(old, language=get_language()))
    ui.confirm_discard = True
    step = 2
    try:
        while True:
            try:
                if step == 2:
                    account_step(ui, draft)
                elif step == 3:
                    network_step(ui, draft)
                elif step == 4:
                    key_step(ui, draft, inspect)
                elif step == 5:
                    service_step(ui, draft)
                elif step == 6:
                    action = review_step(ui, draft, force_check)
                    if action != "edit":
                        return draft, action
                    ui.page(6, tr("Einstellungen bearbeiten", "Edit settings"), [])
                    step = int(ui.choose([("2", tr("Benutzer", "User")), ("3", tr("Verbindung", "Connection")),
                                          ("4", tr("Schlüssel", "Key")), ("5", tr("Dienste", "Services"))], default="5"))
                    continue
                step += 1
            except Navigation as nav:
                if nav.action == "back":
                    if getattr(nav, "review_account", False):
                        step = 2
                    elif step == 2:
                        language_step(ui, get_language())
                        draft.settings = replace(draft.settings, language=get_language())
                    else:
                        step -= 1
                    continue
                raise
    except BaseException:
        draft.clear_secret()
        raise
    finally:
        ui.confirm_discard = False


