#!/usr/bin/python3
"""Dependency-free language screen used before Debian prerequisites are installed."""
from pathlib import Path
import sys
import tomllib

sys.path.insert(0, str(Path(__file__).resolve().parent / "ui"))
from setup_ui import Console, Navigation
from setup_i18n import tr

preferred = "en"
try:
    selected = tomllib.loads(Path("/etc/hotstone-login/server.toml").read_text()).get("installer", {}).get("language")
    if selected in ("de", "en"):
        preferred = selected
except (OSError, ValueError, TypeError):
    pass
if "--saved" in sys.argv:
    print(preferred)
    sys.exit(0)
try:
    with Console(preferred, plain="--plain" in sys.argv, color="never" if "--no-color" in sys.argv else "auto", output_stream=sys.stderr) as ui:
        if "--packages" in sys.argv:
            packages = sys.argv[sys.argv.index("--packages") + 1:]
            ui.set_language(sys.argv[sys.argv.index("--packages") - 1])
            ui.page(1, tr("Server prüfen", "Prepare the server"), [
                tr("1. Dieses Fenster A während der Einrichtung geöffnet lassen.",
                   "1. Keep this server connection (Window A) open throughout setup."),
                "   [OK] Debian 13 amd64       [OK] root       [OK] systemd",
                tr("   [OK] Paketprüfsummen", "   [OK] Package checksums"),
                "",
                tr("2. Fehlende Debian-Pakete für Anmeldung und Sitzungsprotokoll prüfen.",
                   "2. Review missing Debian packages for login and session recording."),
                "   " + "  ".join(packages),
                tr("   Diese Pakete bleiben bei einem späteren Abbruch installiert.",
                   "   Setup uses your Debian sources. These packages stay if you cancel."),
                "",
                tr("3. J und Enter installiert die Pakete. Enter allein beendet das Setup.",
                   "3. In A type Y and press Enter to install. Enter alone stops setup now."),
                tr("   Bitte auf die Kontoauswahl warten.",
                   "   WAIT in A while Debian installs packages. Step 2 opens automatically."),
            ])
            answer = ui.ask(tr("Pakete installieren? j/N", "Install prerequisites? y/N"),
                            allow_back=False, allow_restart=False, max_length=3,
                            help_text=tr("APT installiert nur fehlende Voraussetzungen. Der SSH-Dienst läuft weiter.",
                                         "APT installs prerequisites. Your existing SSH service stays available."))
            if answer.lower() not in ("j", "ja", "y", "yes"):
                sys.exit(130)
        else:
            ui.page(1, "Sprache / Choose the setup language", [
                "1. Wähle die Sprache. / Choose the setup language in Window A.",
                "   Pfeiltasten oder Zahl, dann Enter. / Use Up or Down and press Enter.",
                "",
                "2. Keep this server window open during setup.",
                "   Window A    This terminal or tab running setup on the server",
                "   Window B    A second terminal on your PC, opened in Step 4",
                "",
                "   No packages are installed on this screen."])
            selection = ui.choose([("1", "Deutsch"), ("2", "English")], label="Sprache / Language",
                                  default="1" if preferred == "de" else "2", allow_back=False, allow_restart=False,
                                  help_text="1 Deutsch · 2 English\nEsc: Abbrechen / Cancel")
            print("de" if selection == "1" else "en")
except (Navigation, EOFError, KeyboardInterrupt):
    sys.exit(130)
