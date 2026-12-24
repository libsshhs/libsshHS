# HotStone Setup for Debian 13 amd64 · Preview 12-5

This archive contains hotstone-login 0.1.0~preview.12-5 and libsshhs-server1 0.12.0~beta.3+hotstone.3-1. It requires systemd, PAM and logind. This preview has no independent publisher signature. Check the archive digest through a trusted channel before running the installer.

## Start in Window A on the server

1. On your PC, use your SSH client to connect to the server. Verify its identity. The terminal or tab running setup is Window A. Keep it open throughout setup. Have your provider console available before changing remote access.
2. In Window A, open the extracted directory. Run this command and press Enter. Expect OK for every file. Stop if anything fails.

```sh
sha256sum --strict -c SHA256SUMS
```

3. For a fresh installation, paste the following command into Window A and press Enter. The installer uses root privileges. If you already have a root shell, omit `sudo`. Expect Step 1 in English.

```sh
sudo /bin/sh ./install.sh --lang en
```

4. For an upgrade from Preview 9, 10, 11, 12-1, 12-2, 12-3 or 12-4 using your saved settings, use this command instead of the interactive command in point 3. Use an independent SSH connection or the server console. Wait for the tests and the log path. Check `dpkg-query -W hotstone-login` in the same window and expect `0.1.0~preview.12-5`. Reconnect from your PC before leaving. An upgrade does not start an OpenSSH handover.

```sh
sudo /bin/sh ./install.sh --lang en --apply
```

## Read the window labels

1. **[A | Setup]** marks an action in the server terminal where you started setup. Enter your answer next to the highlighted field. Press Enter.
2. **[B | PowerShell]** means the local prompt on your Windows PC. It starts with `PS` and ends in `>`. Type only the command or answer to the right of the label. Press Enter.
3. **[B | Linux]** means a shell on the server inside that same Window B. You will see your Linux account and a prompt such as `thomo@server:~$`. Commands beginning with `Connect-HotStone` belong at the local PS prompt. To leave Linux after the checks, enter `exit` and press Enter. Wait for the PS prompt.
4. In Window A select the whole block from `& {` through the final `}` on its own line. Leave the window labels out. Some terminals copy selected text automatically. Otherwise use the **Copy** command in the terminal menu. Avoid Ctrl+C in A because it can interrupt setup.
5. In Window B use **Paste** at the local prompt and press Enter once. Use the shortcut shown by your terminal if you prefer the keyboard.

## Follow the nine screens

1. **Prepare the server in Window A.** Check the Debian version and the package list. If prompted, type `y` and press Enter to install missing prerequisites from Debian. These packages remain if you cancel. Expect the account page.
2. **Choose the Linux login in Window A.** Select an existing account or create one. Press Enter. Root installs the software. A separate account signs in later. Grant full sudo access only if this account should administer the server. Enter a new Linux password twice if asked. This password is used by sudo.
3. **Choose the connection in Window A.** Confirm a local server address and a free TCP port with Enter. `0.0.0.0` listens on all IPv4 interfaces. For the PC destination, type the IP address or DNS name your PC uses to reach the server. Omit the port and username. Press Enter. Check the firewall and any forwarding rules yourself. Setup leaves them unchanged.
4. **Prepare the login key on your PC.** In Window A, choose the PC operating system and a new or existing key. Open a second terminal on the PC (Window B). Keep both windows open. The following Windows instructions use the built-in OpenSSH client, PowerShell with a normal interactive console and ConPTY support. On Linux or macOS, press P in the viewer in Window A to display the original text. Select the block and use Copy if needed. Press Enter twice to leave the copy view and viewer. Use Paste in the local terminal (B) and press Enter.
   1. In Window A choose Windows and press Enter. Choose 1 or 2 for a regular Ed25519 file. Choose 3 for a new FIDO2 credential, or 4 for an existing HotStone FIDO2 credential. Press Enter. On the PC press Windows+R, type `powershell -NoProfile` and press Enter. Wait for the PS prompt in Window B. Keep both windows open.
   2. Return to Window A and press Enter to show the verification block. Select from `& {` through the final `}`. Use **Copy** unless your terminal already copied the selection. **Avoid Ctrl+C in A.** If the stop question appears, select Keep working and press Enter.
   3. **Windows PC, B**. At the PS prompt paste once and press Enter. Wait while PowerShell downloads the helper from docs.libsshhs.org and verifies its SHA-256 digest. No file is needed in advance. At [OK] Text verified, type V and press Enter to inspect the text if desired. Only if you trust this setup, type LOAD and press Enter. Wait for [READY].
   4. In Window A type READY and press Enter. If B did not say [READY], type R in A and press Enter for help. If B is stuck at >>, press Ctrl+C in PowerShell only. Wait for the local PS prompt.
   5. In PowerShell (B) type only the command shown after the label in A. Press Enter. For a new FIDO2 login use `New-HotStoneKey -Fido2`. Insert the USB key. Enter its existing PIN only at the local security prompt and touch the device when asked. At Enter passphrase, choose a separate strong file passphrase of at least 12 characters. Press Enter after each entry, including the final file check. Keep both the USB key and the protected file. For an existing HotStone FIDO2 file use `Use-HotStoneKey -Fido2`. Press Enter for .ssh\hotstone-fido2 or type its full path without .pub and press Enter. For the standard file key, omit -Fido2 and follow the passphrase prompts in B.
   6. Wait in PowerShell (B) for `Public key copied to clipboard.` If copying failed, select the single complete line starting with `sk-ssh-ed25519@openssh.com` for FIDO2 or `ssh-ed25519` for a standard key in B and copy it. Return to Window A. At the public key prompt use **Paste** once and press Enter. Hidden input is expected. If retaining the saved key, press Enter in A when asked to compare it.
   7. In PowerShell (B) run `Get-HotStoneKeyFingerprint` and press Enter to see the fingerprint again. Compare every character after `SHA256:` with the value in Window A. In A choose Yes only for an exact match and press Enter. The private key and its passphrase stay on your PC.
5. **Plan access in Window A.** Option 2 keeps the original SSH access. Option 1 prepares an optional switch for Step 8. If blocked, read the reason and press F3 for details. Use Up and Down to select SFTP, banner and autostart. Change a setting with Left or Right and press Enter to review.
6. **Review in Window A.** Type `EDIT` and press Enter to change a step. Type `INSTALL` and press Enter to apply the plan. Wait for the real local SSH and session checks. If setup stops, keep your current connection open. Read the failure and the log path. Where offered, `CHECK` runs tests without activation. The isolated account and PAM test uses a disposable software key. Step 7 verifies actual USB access. Keep the original SSH access available until the PC test succeeds.
7. **Verify a new login from Window B.**
   1. In Window A press Enter. Copy the entire block from `& {` through the final `}` as in Step 4. In the same PowerShell window (B) use **Paste** at the PS prompt and press Enter once. The block already contains both public key details. For Linux and macOS follow the connection block displayed in A.
   2. Wait in B. Compare the user, address, port and full server fingerprint with A. Only if all match type `Y` and press Enter. Unlock the local file when asked. For FIDO2, use the existing key PIN at the security prompt and touch the USB device. Never enter the PIN in Window A or at a Linux password prompt. Stop on any unexpected change. Wait for the Linux shell prompt.
   3. At the Linux prompt in B type `id -un` and press Enter. Expect the login chosen in Step 2. Before a switch type `sudo -l`, press Enter and verify the permissions described in F3. Type `exit` and press Enter. Wait for `[OK] Login test finished` and the local PS prompt.
   4. If B shows `[RETRY]`, stay in PowerShell. A Linux exit status of 127 usually means the last command could not be found. In B at the PS prompt type `Connect-HotStone -Retry` and press Enter. Repeat the checks above. A failed test keeps the switch locked. For a host key mismatch stop and verify the host independently.
   5. In A press Enter and select the result. If you closed B, use the reload option in A to prepare PowerShell again.
8. **Switch only if requested.**
   1. In A check that you have a provider console and that other users, scheduled jobs and tunnels can lose OpenSSH network access. Keep A open.
   2. On the PC in B wait for the local PS prompt. Enter the following command and press Enter.

      ```powershell
      Connect-HotStone -Switch
      ```

   3. Compare the account, address, port and host key with A. For a complete match type `Y` and press Enter. When asked type `SWITCH` and press Enter. Unlock your key and enter your Linux password when sudo asks. When OpenSSH stops, a five-minute timer starts.
   4. Wait for the PS prompt in B. In A press Enter. Check the time left. Only while confirmation is pending, type the following at the PS prompt in B and press Enter.

      ```powershell
      Connect-HotStone -Confirm
      ```

   5. Compare all four details again. For a complete match type `Y` and press Enter. Type `CONFIRM` and press Enter when prompted. Wait for `New HotStone connection confirmed` in B and the result in A. On an error check A before trying again. A timeout or reboot before confirmation triggers recovery. Press F3 in A for recovery instructions.
9. **Check the result in Window A.** Read the actual running and boot states and the log path. Select the reconnect instructions or the log and press Enter to inspect them. On Windows, run `Connect-HotStone -Retry` at the local PowerShell prompt in B to repeat the verified login. Test before closing your original connection. Return to Window A and select Finish. Repeat the checks after the next planned reboot.

## Terminal controls

1. On ordinary pages in Window A, press F3 for context help. Use Page Up and Page Down to scroll. Press Enter to close help.
2. Before applying changes, press F2 to go back. F1 restarts the draft and Esc cancels it after confirmation. Existing Debian prerequisites and PC keys remain. During installation, wait for the safe stopping point.
3. In a basic terminal, run the installer with `--plain`. Use the numbered answers and press Enter after each. To disable colors, use `--color never`.
4. With 256 colours and UTF-8, the screens use a dark editor layout. The steps run down the left edge, the step number is in the status bar. The layout follows the capabilities reported by your terminal. With `--color never`, `NO_COLOR` or the Linux console, the screens keep the Preview 9 layout.

## Verification on the PC

1. **PC, PowerShell B**. Wait for [OK] Text verified before entering LOAD. The Windows helper is verified in memory. PowerShell execution policy stays unchanged. If you see Wrong SHA-256, stop and verify the source independently.
2. **Server, A**. If the download fails, type R and press Enter. Press Enter to retry the automatic download. Only choose O if you need to use a local file.
3. **PC, offline option only**. Transfer [windows-session-12-2.txt](https://docs.libsshhs.org/guides/hotstone/windows-session-12-2.txt) from a connected computer, or use the copy from client/windows in this archive. In A press Enter and copy the offline block. In B paste it at the PS prompt and press Enter. When Full path appears, use Copy as path in File Explorer, paste in B and press Enter. Wait for [OK], type LOAD and press Enter. After [READY], type READY in A and press Enter. Both methods enforce the same digest.
4. **PC, FIDO2**. If the public key paste fails, return to B and run Copy-HotStonePublicKey. Press Enter and wait for confirmation. In A paste once into the hidden public key field, wait for the mask and press Enter. Compare the full login fingerprint with B before confirming. Reuse the key from Step 4. Never paste the USB PIN or file passphrase in A.

The pinned connection checks the client fingerprint, the server's Ed25519 key, the address and the port. It uses a protected temporary known-hosts file. Existing user host records stay intact. If a key changes unexpectedly, stop and compare it through the provider console. In FIDO2 mode Windows keeps an encrypted nonresident key handle file. The USB authenticator performs the signature. A replacement USB device requires enrollment. Keep independent recovery access.

## Neue Serverarchitektur

`hotstone-login.service` besitzt ab Preview 4 den TCP-Listener selbst. Der root-Supervisor nimmt neue Verbindungen zunächst in einer begrenzten Vorstufe an. Erst nach vollständiger SSH-Identifikation und KEXINIT startet er einen separaten privilegierten Broker samt Transport. Schweigende Verbindungen belegen keine dieser teuren Prozesse. Die native SSH-Protokollverarbeitung läuft in `transport_worker.py` unter dem getrennten, gesperrten Konto `hotstone-transport`. Die alte Socket-Unit wird beim geschützten einmaligen Wechsel deaktiviert. Der Autostart gehört zur Service-Unit.

Ein SIGHUP lädt die Konfiguration, ohne den Supervisor oder bestehende Broker zu beenden. Ein neuer Endpunkt wird vor Aufgabe des alten gebunden; bei Fehlern bleibt der bisherige Listener erhalten. Unveränderliche Konfigurationskopien für neue Broker und eine root-private Bestätigung mit Prozessidentität und Konfigurationshash verhindern eine fälschliche Erfolgsmeldung. Ein Wechsel zwischen überlappenden Wildcard-/Einzeladressen am selben Port kann deshalb sicher abgelehnt werden; dafür zuerst einen freien Zwischenport oder eine unabhängige Konsole verwenden. `[::]` verwendet Dualstack, soweit der Kernel ihn unterstützt.

Der Transport erhält nur öffentliche Schlüssel und eng begrenzte private IPC-Aufrufe. Nach Initialisierung greifen eine seccomp-Allowlist, `no_new_privs`, ausgeschaltete Core-Dumps und Ressourcenlimits. Er kann danach keine neuen Dateien öffnen, Prozesse starten oder Netzwerksockets anlegen. Der Broker prüft die an die aktuelle Verbindung gebundene Ed25519-Anmeldesignatur selbst, bevor er Linux-Sitzungsrechte freigibt. Eine Parsermeldung allein autorisiert keine Shell.

Die Hostidentität liegt root-eigen unter `/etc/hotstone-login/host_ed25519` (0600). Die produktive Autorisierung liest `/etc/hotstone-login/authorized_key.json` (0600): Benutzername und öffentlicher Key werden atomar gemeinsam gespeichert. Dadurch kann beim Benutzerwechsel niemals der neue Key noch als vorheriges Konto gelten. `authorized_key.pub` bleibt die öffentliche Kopie. Loginbenutzer und Transport erhalten den privaten Server-Hostkey nicht. Beim ersten Wechsel von einer alten nutzereigenen Hostidentität entsteht eine neue root-private Identität; eine vorhandene gültige root-private Identität bleibt erhalten.

Nach erfolgreicher Schlüsselprüfung übernimmt `session_runner.py` pro Kanal die PAM-Konto-/Sitzungsprüfung und die Registrierung in einer separaten logind-Session. Erst danach wechselt ein Kindprozess unwiderruflich auf UID/GID und Gruppen des Loginbenutzers und startet dessen Shell oder das eingebaute SFTP. Ohne erfolgreiche PAM-/logind-Sitzung wird kein Benutzerprogramm freigegeben. Ein root-Loginbenutzer ist ausgeschlossen.

Der PAM-Auth-Stack verwendet `pam_deny.so`; die bereits unabhängig geprüfte Publickey-Authentifizierung wird nicht durch `pam_authenticate` ersetzt. Unnötige `pam_setcred`-Aufrufe entfallen. Login-Historie stammt aus Debians `pam_wtmpdb` über `common-session`, aktuelle PTY-Belegung weiterhin aus utmp. Der eigene alte wtmp-Schreiber ist entfernt. Der Installer verlangt genau einen aktiven wtmpdb-Eintrag, ändert fremde PAM-Dateien nicht und prüft nach seiner echten Testsitzung einen vollständigen Login-/Logout-Datensatz in `/var/log/wtmp.db`.

## Sicherheitsgrenzen und Funktionsumfang

Die folgenden Werte stehen im `[security]`-Abschnitt der eigenen TOML-Datei:

| Einstellung | Standard | Wirksame Grenze in Preview 11 |
| --- | ---: | --- |
| `auth_timeout` | 20 Sekunden | 10–120 für den gestarteten Broker |
| `max_startups` | 64 noch nicht authentifizierte Verbindungen | Höchstens 256 einschließlich Vorstufe, Warteschlange und laufender Handshakes |
| `max_startups_per_source` | 4 pro IPv4-Adresse / konfigurierter IPv6-Quellgruppe | Höchstens Preauth-Gesamtlimit |
| `source_ipv6_prefix_length` | 48 | Ganze Zahl 1–128; IPv4 und IPv4-gemappte Adressen bleiben /32 |
| `max_handshakes` | 8 | Höchstens 8 teure Handshakes gleichzeitig, höchstens einer je Quelle |
| `max_connections` | 16 | Höchstens 16 Broker/Transport-Paare insgesamt |
| `max_channels` | 8 | Höchstens 8 Kanäle pro Verbindung |
| `admin_networks` | Leere Liste | Optional höchstens 16 ausdrücklich konfigurierte kanonische CIDR-Netze |

Die Vorstufe hat eine absolute Frist von fünf Sekunden für Identifikation und vollständiges KEXINIT und einen auf 35.255 Byte begrenzten Puffer je Verbindung. Fertige Verbindungen können höchstens weitere zehn Sekunden auf einen freien Handshakeplatz warten. Bei einem vollständig mit schweigenden Verbindungen belegten Pool darf eine neue Quelle einen älteren unvollständigen Eintrag ersetzen; vollständige KEXINITs und bestehende Sitzungen werden dafür nicht beendet. Die Serverkennung und alle übernommenen Clientbytes bleiben für den nativen SSH-Transcript unverändert. Eine abweichende native Serverkennung führt zur Ablehnung.

Der Puffer von 35.255 Byte begrenzt ausschließlich die vom Listener gelesenen Präfixdaten. HotStone setzt weder am Listener noch an übernommenen Verbindungen `SO_RCVBUF`. Dadurch bleibt die vom Betriebssystem bereitgestellte TCP-Empfangsautomatik auch im späteren Transport nutzbar. Es wird kein fester hoher Ersatzwert gesetzt und keine globale Kernel-Einstellung geändert. Der Kernelpuffer ist nicht mit der Python-Präfixgrenze gleichzusetzen; eine feste Kernel-Speicherobergrenze je Verbindung wird nicht behauptet.

Nach einer vollständigen gültigen SSH-2-Kennung führt ein ausbleibendes KEXINIT weiterhin zum Schließen nach derselben absoluten Fünf-Sekunden-Frist, aber ohne zusätzliche Quellenstrafe. Stille beziehungsweise unvollständige Kennungen und fehlerhafte Pakete bleiben von dieser Ausnahme ausgeschlossen. Ein wartender Client wird dadurch nicht automatisch kompatibel: Der Server sendet sein KEXINIT weiterhin erst nach bestandenem Preflight. Die einzelnen SSH-Clients und Bibliotheken sind in der Abnahmematrix aufgeführt.

Die frühere zufällige Verwerfung ab zwei offenen Anmeldungen entfällt. Ab dem vierten erfolglosen Versuch steigen Quellensperren von 15 über 30, 60, 120 und 240 auf höchstens 300 Sekunden. Erfolgreiche Authentifizierung beziehungsweise zehn ruhige Minuten setzen die Historie zurück. Die IPv6-Gruppierung verwendet weiterhin standardmäßig /48 und begrenzt dadurch das Rotieren vieler /64-Netze aus derselben Zuteilung. Sie kann mehrere berechtigte Nutzer zusammenfassen. Über `source_ipv6_prefix_length` lässt sich diese bewusste Abwägung an die eigene Netzvergabe anpassen: /56 oder /64 trennt mehr Nachbarn, vergrößert aber die Zahl unabhängig nutzbarer Angriffsgruppen. Beim ausdrücklich angeforderten Präfixwechsel werden alle laufenden und vorgemerkten Verbindungen aus ihren tatsächlichen Gegenstellen neu gruppiert; bereits bestehende Sitzungen bleiben offen. Alte IPv6-Sammelstrafen werden dabei zurückgesetzt, weil sie sich nicht korrekt auf neue Teilnetze verteilen lassen. IPv4-Strafen und unveränderte Präfixhistorien bleiben erhalten.

Eine nichtleere `admin_networks`-Liste reserviert je zwei Vorstufen-, Handshake- und Gesamtverbindungsplätze **innerhalb** der vorhandenen Grenzen. Dafür müssen die wirksamen Grenzen für Preauth, Handshakes und Gesamtverbindungen jeweils mindestens drei betragen. Die Zuordnung benutzt die tatsächliche Socket-Gegenstelle, nicht SSH-Umgebungsvariablen oder die pauschale IPv6-Quellengruppe. Einträge wie `0.0.0.0/0` und `::/0` sind nicht zugelassen. Beispiel für eigene feste Administratoradressen; die Dokumentationsadressen vor Verwendung ersetzen:

```toml
[security]
auth_timeout = 20
max_startups = 64
max_startups_per_source = 4
source_ipv6_prefix_length = 48
max_handshakes = 8
max_connections = 16
max_channels = 8
admin_networks = ["203.0.113.8/32", "2001:db8:1234:1::8/128"]
```

Das ist eine Priorisierung bei der Annahme, keine Anmeldung ohne Schlüssel und keine Firewallregel. Wenn HotStone der alleinige Fernzugang werden soll, die tatsächlich verwendeten festen Administratoradressen oder kontrollierten Netze vor dem Abschalten von OpenSSH ausdrücklich in `admin_networks` eintragen und den Zugang prüfen. Ohne konfigurierte Netze gibt es keine reservierte Administratorkapazität. Nutzer und Angreifer innerhalb derselben priorisierten Quelle teilen weiterhin deren Grenzen. Für einen einzigen öffentlichen Fernzugang bleibt eine Firewall-Begrenzung auf bekannte Administratornetze sinnvoll; endliche Prozess- und Netzwerkressourcen bieten keine allgemeine DDoS-Garantie.

Alte gültige höhere TOML-Werte bleiben lesbar und werden auf die Grenzen dieser Version begrenzt. Explizit kleine alte Werte bleiben erhalten. `MemoryMax=1G`, `OOMPolicy=continue`, abgestufte OOM-Auswahl und abgefangene Startfehler schützen den Supervisor. Benutzerprogramme erben die höhere OOM-Opferpriorität der Netzwerkprozesse nicht. Das Speicherbudget ist eine Betriebsplanung, keine bewiesene obere Grenze für jede parallele Kanal- und Benutzerlast. Messungen und offene Cgroup-/OOM-Abnahmen stehen im Bericht.

HotStone verwaltet derzeit ein gewähltes Linux-Anmeldekonto mit einem Ed25519-Dateischlüssel oder einem HotStone-FIDO2-Schlüssel. Der **SFTP-Schalter steuert das eingebaute Subsystem**. Vollständiger Shellzugang erlaubt weiterhin Dateitransfers mit anderen Befehlen. Er ist daher kein Dateitransferverbot.

Der frühere `hotstone-login-listen`-Pfad und `hotstone-login@.service` sind bewusst stillgelegt. Separate Forwarding-Listener werden von der neuen Architektur noch nicht unterstützt; ein sicherer authentifizierter Forwarding-Broker ist nicht implementiert. Die alten Einzelbenutzerdienste werden nicht als Ausweichpfad verwendet. Bestehende OpenSSH-Tunnel oder zusätzliche Nutzer werden nicht automatisch importiert.

## Test the OpenSSH handover from a server shell

1. In step 5 of the server wizard, option 1 prepares a protected switch. Option 2 keeps the existing access. After an upgrade using `--apply`, run the following command in your verified HotStone session to request a switch. It repeats the checks and leaves OpenSSH running. Read any blocking unit name and its state before proceeding.

```sh
sudo hotstone-login-setup --apply --request-openssh-switch
```

2. On the PC, open a **new** HotStone connection after the request. In that new server shell, paste the following command and press Enter. It starts recovery before stopping the verified Debian OpenSSH network listener. Check the deadline printed by the server.

```sh
sudo hotstone-login-setup --switch-openssh
```

3. For the first test, do not confirm. The server should restore the previous OpenSSH service and socket settings after five minutes. A reboot during this window also triggers recovery. From the PC, verify a fresh login through OpenSSH. For immediate recovery, run `sudo hotstone-login-setup --rollback-openssh` in an open server shell.
4. Only for a permanent switch, repeat steps 1 and 2. Within five minutes open **another new HotStone connection** from the PC, verify the user with `id -un`, then confirm in that connection using the following command.

```sh
sudo hotstone-login-setup --confirm
```

5. In that server window run the following check. After a confirmed handover the HotStone service should be active and enabled. Neither `ssh.service` nor `ssh.socket` should be active or enabled. The packaged OpenSSH host key generator and the local Unix socket may remain available. No SSH configuration files or firewall rules are removed.

```sh
systemctl --no-pager show -p Id,ActiveState,UnitFileState hotstone-login.service ssh.service ssh.socket
```

Eine offene Übergabe blockiert alle mutierenden dpkg-Transaktionen, damit insbesondere ein OpenSSH-Update die gesicherten Rückkehrdateien nicht austauscht. APT und unattended-upgrades nutzen denselben dpkg-Hook. Bereits laufende Paketaktionen und die Lücke vor dem dpkg-Datenbanklock werden ebenfalls erfasst. Temporäre `.lease-*`-Reste werden nicht als gültige Transaktionsdaten gelesen. Bei einem internen Verwaltungsfehler darf ein nachgewiesener dpkg-Aufruf nur nach unabhängig erneut belegtem inaktivem Übergabezustand mit Warnung fortfahren. Offene, gehaltene oder nicht sicher feststellbare Zustände bleiben gesperrt. Offline-Image-Wurzeln bleiben getrennt. Details: `docs/PREVIEW5-PAKETVERWALTUNG.md`.

## Konfiguration, Änderungen und Recovery

HotStone verwendet `/etc/hotstone-login/server.toml`; der validierte aktive Stand liegt in `/var/lib/hotstone-login/active.toml`. Banner stehen unter `/etc/hotstone-login/banner.txt`, root-private Setup-Protokolle unter `/var/log/hotstone-login/`. **`/etc/ssh/sshd_config` wird weder verändert, ersetzt noch umbenannt.** Alle Setup-Einstellungen können später geändert werden:

```sh
sudo hotstone-login-setup
sudo hotstone-login-setup --check
sudo hotstone-login-setup --apply
sudo hotstone-login-setup --recover
```

`--check` benötigt ein vorhandenes Konto und die installierten Produktionsvoraussetzungen. Es startet eine kurzlebige Loopback-Instanz mit root-Broker, separatem Parser, seccomp, PAM, logind und Sitzungsstart. Geprüft werden Login, Ablehnung eines fremden Keys, PTY, Exitstatus, SFTP-Option und vollständige Login-Historie. Der temporäre Testkey wird nie im öffentlichen Listener autorisiert. Der Test aktiviert keine geplanten Benutzer-, Rechte-, Konfigurations- oder Dienständerungen; reale Test-Sitzungen erzeugen jedoch Accounting-/Journal-Einträge und gegebenenfalls das sichere Laufzeitverzeichnis. Ein ausstehendes Journal muss zuerst ausdrücklich behandelt werden. `--apply` prüft und aktiviert die gespeicherte Konfiguration; ein gespeicherter OpenSSH-Wunsch allein deaktiviert keinen Dienst.

Reine Konfigurationsänderungen verwenden den verbindungserhaltenden Reload. Die erstmalige Umstellung von Preview 3 sowie ein Paketwechsel benötigen vorher einen unabhängig belegten Zugang: den tatsächlichen externen OpenSSH-Anmeldeweg mit aktivem Listener und dauerhaftem Autostart oder eine lokale Konsole. Ein nur als aktiv angezeigter SSH-Dienst genügt nicht.

Ein direktes `dpkg -i` darf ein laufendes HotStone nicht überschreiben. Die Maintainer-Skripte prüfen vor dem Entpacken den Dienstzustand und die Kernel-Sperre der laufenden Prozesse. Supervisor und Root-Broker halten diese Codesperre für ihre Lebensdauer; Paketmarker verhindern einen Start vor erfolgreichem Abschluss der jeweiligen Paketkonfiguration. Der Supervisor vergleicht außerdem vor jedem Brokerstart den Inhalt aller Pythonmodule und der nativen Bibliothek mit seinem Startzustand. Ein Fehler beendet keine bereits bestehende Verbindung, startet aber keinen gemischten neuen Broker.

Updates deshalb über `sh ./install.sh` aus einer tatsächlich unabhängig nutzbaren OpenSSH-Sitzung oder von der Serverkonsole ausführen. Der geführte Ablauf prüft den Zugang und stoppt HotStone erst danach. Ein direkter Paketaufruf stoppt den Dienst nicht automatisch. Ein abgebrochener Paketwechsel muss abgeschlossen oder mit den protokollierten Rückkehrpaketen wiederhergestellt werden; verbleibende Übergabemarker nicht blind löschen. Der Versionsschutz ist kein Schutz vor einem Administrator, der gleichzeitig absichtlich Dateien oder Dienste außerhalb dieses Ablaufs verändert.

Auch `apt remove hotstone-login` darf den letzten Fernzugang nicht unbemerkt entfernen. Zuerst OpenSSH aktivieren und einen neuen externen Login darüber herstellen. Alternativ direkt an der lokalen Konsole `sudo hotstone-login-setup --authorize-local-removal` ausführen und die angezeigte Bestätigung eingeben; die Freigabe gilt einmalig fünf Minuten für dieselbe Konsolensitzung. Sie ist kein allgemeiner Force-Schalter. Ein SSH-Pseudoterminal gilt nicht als Konsole.

Konten, Pakete, Schlüssel und Dienste besitzen Wiederherstellungsdaten und einen dauerhaften Commitpunkt. Diagnostikfehler eines verschwundenen Terminals oder einer vollen Logdatei unterbrechen die Rücknahme nicht; echte Schreibfehler an Zustandsdaten bleiben Fehler. Geänderte Konten, aktive Sitzungen und fremde Daten werden nicht für einen scheinbar erfolgreichen Rollback entfernt. Vierzehn unveränderte Rückkehr-DEBs umfassen die acht Loginrevisionen `preview.1-1` bis `preview.1-8`, `preview.2-1`, `preview.3-1`, `preview.4-1`, `preview.5-1`, das ursprüngliche Native `0.12.0~beta.3-1` und das bisherige lokale Native `0.12.0~beta.3+hotstone.1-1`. Sie dienen ausschließlich der Wiederherstellung des vorherigen Standes.

## Tests, Build und Herausgebersignierung

Im Quellprojekt `source/`:

```sh
python3 -B tools/build.py
python3 -B -m unittest discover -s tests -v
python3 -B tools/native_smoke.py
python3 -B tools/verify.py
```

Der Build benötigt `dpkg-deb`; reale lokale SSH-Tests benötigen OpenSSH-Client und die aufgeführten Laufzeitbibliotheken. Paket-/Bundletests untersuchen den vorherigen Build unter `dist/`. Ohne Build melden sie ihren Anteil ausdrücklich als ausgelassen. Unprivilegierte Protokolltests dürfen keinen erfolgreichen UID-Wechsel, PAM-/logind-Start oder realen Serverwechsel behaupten.

Diese Lieferung erzeugt keinen weiteren kurzlebigen Signaturschlüssel. `tools/release_sign.py` verlangt für eine spätere Herausgebersignatur einen extern verwalteten dauerhaften Ed25519-Schlüssel und einen unabhängig festgelegten öffentlichen Pin. Ein Schlüsselwechsel benötigt die echte Signatur des zuvor vertrauten Schlüssels über eine passende Übergangserklärung. Ohne den privaten Preview-4-Schlüssel ist dessen Übergangssignatur nicht nachträglich herstellbar. Der neue Dauervertrauensanker muss daher vom Herausgeber separat etabliert werden. Anleitung und Grenzen: `docs/SIGNIERUNG.md`. Die aktuelle ZIP und die DEBs sind ausdrücklich keine offiziell signierte Veröffentlichung.

## Compatibility

Preview 11 preserves up to 64 inexpensive preauthentication connections by default, at most 8 expensive handshakes and one active handshake per source. It leaves TCP receive-buffer autotuning untouched throughout the connection. A five-second timeout after a complete valid SSH identification closes that attempt without adding a source penalty. IPv6 grouping defaults to /48 and can be configured through `source_ipv6_prefix_length` (integer 1–128). An explicit prefix change reclassifies active and pending peers and resets only the old IPv6 penalty history; it does not close established sessions. Configure `admin_networks` and verify the actual login before making HotStone the sole remote access path. These networks reserve two slots inside existing limits and do not bypass key authentication or change the firewall. See the acceptance matrix for outstanding client compatibility and delayed-network upload checks.

Configuration reloads preserve established connections. Package replacement requires independent access and a stopped HotStone runtime. Direct live replacement is refused; the guided installer performs the checked transition. Pending handover still blocks package mutations, but stale temporary lease files no longer block unrelated updates outside handover. Removal from automation has no blanket bypass; use a verified independent SSH session or the documented one-use consent in the same actual console session.

The SSH parser runs as a separate sandboxed transport user. Root brokers independently verify authentication; privileged PAM monitors create logind sessions before releasing non-root user programs. Full privileged Debian installation, PAM/logind, reboot/handover, native Windows/macOS acceptance and independent publisher signing remain open. See the detailed report and target acceptance checklist for measured coverage and remaining gates.
