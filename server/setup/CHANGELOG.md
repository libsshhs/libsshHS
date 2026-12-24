## 0.1.0~preview.12-5 — Debian 13, 24.12.2026

- Security: The setup lock file is private to root. In earlier versions any local account could hold the lock and block setup, the timed OpenSSH recovery and package upgrades. It gave no access to other accounts or data. The next setup run corrects an existing lock file.
- Setup stops if the lock file is a link, belongs to another account or is writable by others.
- The native library, the Windows helper and saved settings are unchanged. The rollback archive includes Preview 12-4.

## 0.1.0~preview.12-4 — Debian 13, 16.12.2026

- Fix F-01: An interactive login now opens a terminal when the client sends no terminal name, e.g. `ssh -tt` from cron, CI or systemd without TERM. OpenSSH behaves the same way. TERM stays unset in that session.
- libsshhs-server1 0.12.0~beta.3+hotstone.3-1 is rebuilt from the frozen Preview 12-2 native tree plus docs/native-f01.patch with Rust 1.100.1. Two independent builds on Debian 13 were bit-identical. Guards and transition markers are unchanged from hotstone.2.
- The rollback archive includes Preview 12-3 and libsshhs-server1 hotstone.2. The Windows helper is unchanged.

## 0.1.0~preview.12-3 — Debian 13, 15.12.2026

- Clarify cancellation and restart in both languages. Repair the log version, package recovery checks and test fixtures.
- Keep the verified 12-2 Windows helper. Include Preview 12-2 in rollback inputs.

# Änderungen / Changelog

## 0.1.0~preview.12-2 — Debian 13, 15.12.2026

- Windows PowerShell downloads the pinned Windows helper automatically during setup and reconnect. SHA-256 verification and explicit LOAD remain mandatory. Only O selects the offline file prompt.
- Step 4 explains how to retry the public FIDO2 key paste without creating another credential. The native library and the Windows helper are byte-identical to Preview 12-1.
- The rollback archive includes the previous 12-1 application package.

## 0.1.0~preview.12-1 — Debian 13, 15.12.2026

- Windows setup now offers a HotStone Ed25519-SK login alongside the standard Ed25519 file login. Existing installations keep their method.
- In FIDO2 mode the native transport and the privileged broker require signed user presence and verification. The broker binds the SSH session, Linux user, key, relying party and assertion counter. A positive counter must increase.
- The security key PIN is handled locally. The server verifies the signed UV flag and cannot distinguish verification methods on a device with multiple methods.
- Use the local Windows file included in this preview. Both checks use .NET SHA-256, including when Get-FileHash is unavailable. The rollback archive includes version 11-3.

## 0.1.0~preview.11-3 — Debian 13, 15.12.2026

- Window A is the terminal or tab running setup on the server. Window B identifies the local PowerShell prompt or the Linux shell after login.
- The copy screens, key transfer, help, retry and recovery messages work with different terminal copy settings and shortcuts.
- The versioned Windows text has a new SHA-256 pin. Earlier downloads keep their original names and pins.

## 0.1.0~preview.11-2 — Debian 13, 15.12.2026

- Correct the Linux prompt example and remove duplicate startup instructions in the packaged README. The installer code, PowerShell text and native runtime are identical to revision 11-1.

## 0.1.0~preview.11-1 — Debian 13, 15.12.2026

- Setup identifies where to type using [A | Setup], [B | PowerShell] and [B | Linux]. Command rows and input fields are separate from instructions. The labels also appear on monochrome and plain terminals.
- Step 7 explains Linux exit status 127 and offers a verified retry in PowerShell. A nonzero session status clears the login test. SSH errors and errors from the two handover actions have distinct messages.
- Step 8 shows the local prompt to wait for before either PowerShell command. It keeps both confirmations and the server recovery deadline.
- The Windows session text is pinned to this release. The archive includes the Preview 10 rollback package. The native runtime is unchanged.

## 0.1.0~preview.10-1 — Debian 13, 15.12.2026

- The setup screens use a dark editor layout: menu bar, activity bar with the nine steps, tab, breadcrumb, a gutter for instruction numbers, a full-width selection row and a status bar with the step badge.
- The layout needs 256 colours or truecolor, UTF-8 output and at least 60×14 cells. TERM=xterm qualifies by default. NO_COLOR, --color never, TERM=linux, TERM=dumb and non-UTF-8 output keep the Preview 9 layout.
- A screen that fits 80×24 only in the wider Preview 9 text column keeps that layout instead of scrolling. Copy panels and the P copy view stay unchanged.
- The archive includes the Preview 9 rollback package. The Windows session file, the native runtime and all setup logic are unchanged from Preview 9.

## 0.1.0~preview.9-1 — Debian 13, 14.12.2026

- Steps 1 to 9 identify the active window and the next action. Setup asks before discarding work on Ctrl+C at interactive prompts.
- In Step 4 one selection loads a pinned Windows text file over HTTPS or from the local archive. PowerShell waits for LOAD. The server window waits for READY. R opens troubleshooting without resetting the draft.
- In Step 7 one block carries the address, account, port and public key data. The helper validates the fields and still pins the SSH host key before authentication.
- The switch pages show the host fingerprint, commands, time left and outcome. The installer uses the same server and native transport as Preview 8.

## 0.1.0~preview.8-1 — Debian 13, 14.12.2026

- Nine compact terminal steps place each question, action and key bar together. Arrow keys edit settings. Password and pasted key fields hide input length.
- Window A explains the server action. Window B uses the verified PowerShell session for local key checks, protected logins and the two separate switch commands. No Windows executable is distributed.
- The switch page reads the server deadline. The final page shows service state, autostart, the configuration and the test log. OpenSSH is preserved by default.
- The archive includes the Preview 7 rollback package. The native runtime is unchanged.

## 0.1.0~preview.7-1 — Debian 13, 14.12.2026

- Assistent und Befehlszeile verwenden dieselbe Freigabe. Der verifizierte Debian-Schlüsselgenerator und der lokale Unix-Socket bleiben bei einer Netzwerkumschaltung erhalten. Unbekannte aktive SSH-Einheiten oder abweichende Dienstdateien sperren die Umschaltung mit einer Begründung.
- Der temporäre Testprozess erhält einen eigenen systemd-Scope. Die laufende Anmeldung bleibt für die Erkennung erhalten. PAM und logind müssen weiterhin eine eigene Sitzung belegen.
- Die Paketkonfiguration legt auf Minimalinstallationen das fehlende Verzeichnis für lastlog2 an. Vorhandene Login-Daten und Berechtigungen bleiben unverändert.
- Das Rückkehrpaket für Preview 6 ist enthalten. Das native Paket bleibt unverändert.
- Die Abschlussprüfung wertet den verwalteten Dienst `hotstone-login.service` aus. Damit entfällt die falsche Warnung über einen inaktiven HotStone-Zugang, wenn der frühere Socket deaktiviert ist.
- Der lokale Schlüsseltest erkennt auch die kurze englische Passphrase-Abfrage von OpenSSH 9.6. Er prüft weiterhin, ob der private Schlüssel verschlüsselt ist und sich mit der eingegebenen Passphrase öffnen lässt.

## 0.1.0~preview.6-1 — Korrektur der Preview-5-Nachprüfung, 14.12.2026

- P5-01: Kein dauerhaftes Setzen von SO_RCVBUF mehr. TCP-Empfangsautotuning bleibt für den übernommenen Socket verfügbar; Python-Präfixgröße, Verbindungszahl und Fristen bleiben begrenzt. Keine globale Kernel-Änderung und kein fester hoher Ersatzpuffer.
- P5-02: Ein Timeout nach gültiger vollständiger SSH-2-Kennung schließt die Vorstufe ohne zusätzliche Quellenstrafe. Unvollständige oder fehlerhafte Kennungen und fehlerhafte Pakete bleiben geschützt. Die absolute Fünf-Sekunden-Frist und die KEXINIT-Voraussetzung für Brokerstarts bleiben erhalten.
- P5-03: `[security].source_ipv6_prefix_length` ist als Ganzzahl 1–128 konfigurierbar, Standard weiter 48. IPv4/mapped IPv4 bleiben /32; tatsächliche Gegenstelle und Admin-/Public-Trennung bleiben maßgeblich. Reload gruppiert auch bestehende Preflight-Datensätze konsistent neu. Beim bewussten Präfixwechsel wird nur alte IPv6-Strafhistorie zurückgesetzt.
- Bedienung: `admin_networks` vor Verwendung als alleiniger Fernzugang ausdrücklich empfohlen. Die Kennzeichnung „OpenSSH beibehalten, aber deaktivieren – empfohlen“ und das Passwortminimum von 12 Zeichen bleiben erhalten.
- Paketierung: Loginversion Preview 6, vierzehn gepinnte Rückkehr-DEBs einschließlich Preview 5. Native .2, DSO, Testclient und Rust-Quellen bleiben byteidentisch; kein neuer Rust-Build für diese Revision.
- Nachweise: neue gezielte Regressionen und TCP-Prüfungen; tatsächliche Ergebniszahlen stehen im aktuellen Prüfbericht und unter `test-results/`. Fremdberichtete Rust-Läufe werden von eigenen Läufen getrennt.
- Freigabe: Dauerhafter Herausgeberschlüssel und tatsächliche Signatur sowie vollständige Debian-/Root-/PAM-/systemd-/Reboot- und native Clientabnahme bleiben offen. Bisherige Veröffentlichungen und GitHub unverändert.

## 0.1.0~preview.5-1 — Korrektur der Preview-4-Nachprüfung, 14.12.2026

- P4-01: Speicherarme Vorstufe bis zum vollständigen SSH-KEXINIT. Standard 64 Plätze, maximal 256; vollständige Broker/Transport-Paare weiterhin maximal 16, davon höchstens 8 gleichzeitig vor abgeschlossener Anmeldung. Fünf-Sekunden-Frist, ein aktiver Handshake je Quelle, IPv6-/48-Gruppierung, steigende Quellensperren statt zufälliger Frühablehnung. Neue Quellen können schweigende Vorstufen verdrängen; bestehende authentifizierte Sitzungen bleiben erhalten.
- P4-01: Optionale explizite Administrator-Netzliste reserviert innerhalb der vorhandenen Grenzen je zwei Vorstufen- und Handshakeplätze. Keine Umgehung der Schlüsselprüfung, keine automatische Firewalländerung und keine Übernahme ungeprüfter SSH-Umgebungsvariablen.
- P4-02: Abgebrochene temporäre Lease-Dateien blockieren Paketänderungen nicht. Bei internen Verwaltungsfehlern darf ein verifizierter dpkg-Prozess nur nach erneut belegtem inaktivem Übergabezustand mit Warnung fortfahren. Offene/unklare Übergaben und gehaltene Sperren bleiben geschützt.
- P4-03: Direkte Paketwechsel während laufendem HotStone werden vor dem Entpacken verweigert. Supervisor und Broker halten Code-Leases; dauerhafte Übergabemarker verhindern verfrühte Neustarts. Inhaltsidentität aller Pythonmodule und der nativen Bibliothek wird vor neuen Brokerstarts geprüft. Der geführte Installer verwendet weiterhin den unabhängig geprüften Zugang und stoppt für einen Paketwechsel kontrolliert.
- P4-04: Entfernung aus Konfigurationsmanagement und HotStone-Sitzungen sowie die einmalige fünfminütige Freigabe an derselben echten Konsole sind ausdrücklich erklärt. Kein pauschaler Force-Schalter allein wegen aktivem OpenSSH.
- P4-05: Herausgebersignierung verlangt künftig einen dauerhaft extern verwalteten Ed25519-Schlüssel, einen unabhängig festgelegten Pin und bei Rotation eine echte Übergangssignatur. Keine neue kurzlebige Lieferschlüsselidentität. Die tatsächliche Signatur und der unabhängige Vertrauensanker bleiben für diese private Preview offen.
- Tests: deterministische PTY-Ereignissynchronisation, vollständiges Leeren des Ausgabepuffers vor Prozessende-Auswertung, tatsächliche CPU-Lastläufe, portable Prüfung abgelehnter Hook-Aufrufe, lokale SSH-Nachstellungen der Preauth-Belegung.
- Unverändert: DE/EN, OS-spezifische lokale Schlüsselanleitung, Befehlsleiste, eigene TOML, unveränderte sshd_config, Passwortminimum 12 Zeichen und „OpenSSH beibehalten, aber deaktivieren – empfohlen“.
- Alle Quellen, Pakete, historischen Vergleichsstände und aktuellen Nachweise in einer vollständigen ZIP; vorherige Veröffentlichungen und GitHub bleiben unverändert.

Die folgenden Abschnitte sind historische Versionsnotizen. Ihre damaligen Architektur-, Signatur- und Testaussagen beschreiben den jeweiligen damaligen Stand.

## 0.1.0~preview.4-1 — Korrektur der Preview-3-Nachprüfung, 14.12.2026

- N-01: Eigener verwalteter TCP-Listener, SIGHUP-Reload mit unverändertem Supervisor und bestehenden Brokern; neue Endpunkte werden zuerst gebunden. Fehler lassen den vorherigen Listener aktiv. Migration/Paketwechsel verlangen unabhängigen Zugang. Recovery-Diagnostik verträgt Terminal-/Logausfälle.
- N-02: Konservative wirksame Grenzen 16 Gesamtverbindungen, 8 Preauth, 4 je Quelle als Standard und 8 Kanäle; OOMPolicy=continue, abgestufte OOM-Auswahl, Startfehler nur für die betroffene Verbindung. Reale begrenzte Speichermessungen dokumentiert; gebootete OOM-Abnahme bleibt offen.
- N-03: Installerprüfung über kurzlebigen produktiven Loopback-Broker samt getrennter Identität, seccomp, PAM, logind, PTY, SFTP und abgeschlossener Login-Historie. Alter Einprozess-Harness bleibt ausschließlich Entwickler-Testwerkzeug.
- N-04: Paketentfernung prüft tatsächlichen externen OpenSSH-Zugang und Autostart; alternative Konsolenfreigabe einmalig und fünf Minuten gültig. Frische, nie bestätigte Installer-Rücknahme ist eng an tatsächlichen Vorfahren-FLOCK und Journal gebunden.
- N-05: IgnoreUnknown=KnownHostsCommand vor KnownHostsCommand=none in sämtlichen Clientblöcken.
- N-06/N-08: wtmpdb und libpam-wtmpdb als Abhängigkeiten; kein eigener Alt-wtmp-Schreiber, genau eine wirksame PAM-Buchführung, read-only Historyprüfung; pam_deny statt pam_permit, keine unnötigen Credentials-Aufrufe.
- N-07: Globaler dpkg-Pre-Hook mit Prozess-Leases und echten Paketdatenbanklocks schützt die gesamte offene OpenSSH-Übergabe einschließlich konkurrierender APT-Aufrufe. Offline-Image-Operationen betreffen den Host nicht.
- N-09: 13 direkte Rust-Regressionstests für Cookie, Transcript, Freigabe, fehlerhafte Brokerantworten, Replay/Rekey und Legacy-Opt-out. Native Release-Artefakte erneut byteidentisch gebaut; Version .1 bleibt erhalten.
- N-10: Eine Download-ZIP enthält vollständige signierte Projekt-ZIP, .zip.sig, Schlüssel, Bericht und Nachweise. Ein unabhängiger Herausgeber-Vertrauensanker wird ausdrücklich nicht behauptet und bleibt vor öffentlichem Release erforderlich.
- Zusätzlicher Übergangsschutz: atomare Bindung von Login-Key und Linux-Konto; neue Benutzerkeys können während Reload nicht für das vorherige Konto gelten.
- Unverändert: DE/EN, OS-spezifische lokale Schlüsselanleitung, Befehlsleiste, eigene TOML, unveränderte sshd_config, Passwortminimum 12 Zeichen und „OpenSSH beibehalten, aber deaktivieren – empfohlen“.
- Elf unveränderte Rückkehr-DEBs einschließlich Preview 3; vollständige Quellen, Berichte und Prüfnachweise in einer Lieferung. Keine veröffentlichten Pakete oder GitHub-Referenzen geändert.

Die folgenden Abschnitte dokumentieren historische Änderungen. Ihre damaligen Architektur- und Testaussagen beschreiben nicht den aktuellen Preview-4-Stand.

## 0.1.0~preview.3-1 — private Audit-Korrektur

Ausgangsstand ist die vorherige private Preview 2 auf Basis des am 13.12.2026 aktuellen offiziellen r8-Webpakets. Die ursprünglichen Preview-2-Dokumente einschließlich damaliger Prüfergebnisse stehen unverändert und klar als historisch markiert unter `docs/audit-history/`.

### Server und Authentifizierung

- Neue root-seitige Verbindungsannahme mit einem unabhängig prüfenden Broker je Verbindung. Der native Netzwerkparser läuft unter `hotstone-transport`, nicht als Loginbenutzer oder root.
- seccomp-Allowlist, `no_new_privs`, unterbundene Core-Dumps, beschränkte Ressourcen und begrenztes privates IPC für den Transport.
- Die Brokerprüfung bindet Hostsignatur und Ed25519-Anmeldesignatur an die konkrete Verbindung und ein frisches Austausch-Cookie. Eine Parsermeldung allein reicht nicht zur Freigabe einer Linux-Sitzung.
- Produktiver privater Hostkey ausschließlich root-eigen unter `/etc/hotstone-login/host_ed25519`; getrennte öffentliche Login-Key-Kopie. Beim erstmaligen Wechsel von einer alten nutzereigenen Hostidentität entsteht ein neuer Hostfingerabdruck. Bestehende gültige root-private Identitäten bleiben erhalten.
- Separate privilegierte PAM-Monitore für Konto-/Sitzungspolitik, Login-Accounting und logind-Scope. Benutzerprogramme starten erst nach erfolgreicher Registrierung unter Ziel-UID/-GID und deren Gruppen.
- Authentifizierungsfrist, globale und quellenbezogene Preauth-Grenzen, Gesamtverbindungen und Kanäle sind validierte TOML-Einstellungen. Zusätzliche frühe Ablehnungen und zeitweilige Quellensperren begrenzen Fehlanmeldungen.

### Lokales Native-Paket und beabsichtigte Einschränkungen

- Neuer lokaler Native-Build `0.12.0~beta.3+hotstone.1-1` mit der benötigten Privilege-Separation-Erweiterung. Das bisher veröffentlichte `0.12.0~beta.3-1` bleibt byteidentisch im Rollbackmaterial.
- `hotstone-login.service` verwendet den neuen Broker; `hotstone-login.socket` verwendet `Accept=no`.
- Der frühere CLI-Listener und `hotstone-login@.service` sind stillgelegt. Separate Forwarding-Listener werden abgewiesen, bis ein sicherer authentifizierter Forwarding-Broker implementiert ist.

### Setup und lokale Clients

- Neue Administratorkennwörter: mindestens 12 Unicode-Zeichen, verdeckte Wiederholung, Validierung vor Systembefehlen, stdin-Übergabe an chpasswd.
- Neue lokale Schlüsselpassphrasen: 12–128 Unicode-Zeichen, Wiederholung und positive/negative Entsperrprobe vor Übernahme. Vorhandene Schlüssel und deren Passphrasen werden nicht verändert.
- Linux/macOS verwenden Standardwerkzeuge und private FIFOs; keine neue lokale Python-Abhängigkeit. Windows verwendet SecureString-Eingaben, private ACLs und stdin des Kindprozesses. Kein Geheimnis in Argumenten, Umgebungsvariablen oder regulären Hilfsdateien; kein ungeschützter Ersatz bei Fehlern.
- Verbindungsblöcke pinnen den geprüften öffentlichen Ed25519-Hostkey in einer privaten temporären `known_hosts` mit `StrictHostKeyChecking=yes`.
- DE/EN-Texte erklären die Reichweite von `0.0.0.0` und die Begrenzung des SFTP-Schalters auf das eingebaute Subsystem.
- PowerShell-Anleitung für interaktives Einfügen; keine Execution-Policy-Änderung und kein Bypass.
- **OpenSSH beibehalten, aber deaktivieren – empfohlen** bleibt erhalten. Eigene HotStone-Konfiguration; `sshd_config` bleibt unverändert.
- sh/sudo-Eskalation funktioniert auch ohne Ausführungsbit. Root-geprüftes, gesperrtes Staging entfernt beim nächsten Start nur eigene belegte Reste.

### Pakete, Recovery und Auslieferung

- Abhängigkeiten für PAM/logind, lastlog2, seccomp, systemd und util-linux; Python 3.11 oder neuer als Vorababhängigkeit. Sysusers- und PAM-Dateien gehören zum neuen Loginpaket.
- Paketwechsel/Entfernung blockieren eine offene OpenSSH-Übergabe. Sperren und dauerhafter Paketwechselmarker schließen unzulässige Parallelabläufe aus.
- Zehn ursprüngliche Rückkehr-DEBs werden mit bekannten SHA256-Werten geprüft: acht r1-Loginrevisionen, Preview-2-Login und ursprüngliches Native.
- SHA256-/SHA512-Manifeste erfassen die ausgelieferten Dateien. Die vollständige Übergabe erhält eine gesonderte Ed25519-Signatur mit separat veröffentlichtem öffentlichem SHA256-Pin. Dies ist keine offizielle Release- oder Authenticode-Signatur.
- Neue Regressionstests und gespeicherte Client-Skript-Fixtures. Aktuelle Gesamtzahlen und Artefaktprüfungen stehen im abschließenden Bericht und den maschinenlesbaren Protokollen; alte Prüfzahlen werden nicht übernommen.

Die native Windows-/macOS-Abnahme und die vollständige privilegierte Debian-Systemabnahme einschließlich PAM/logind, Dienstwechsel, Upgrade, Removal und Reboot bleiben offen. Veröffentlichte Pakete oder GitHub-Referenzen wurden nicht verändert; es wurde keine GitHub-Aktion ausgelöst.

## English

Private Preview 3 adds a separate sandboxed SSH transport identity, independently verifying privileged brokers, root-owned host keys, PAM/logind session monitors and admission limits. The required native extension ships under the new local version `0.12.0~beta.3+hotstone.1-1`; published artifacts remain unchanged. New passwords require at least 12 Unicode characters, local key creation proves encryption before publishing files, and connection blocks enforce exact host-key pinning. Recovery and package lifecycle protections, dependencies, scripts and audit evidence are updated. The legacy listener and separate forwarding setup are retired. Full privileged Debian and native Windows/macOS acceptance remain explicitly open. A delivery-specific signature is separate from project release signing and Authenticode.
