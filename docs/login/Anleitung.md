# Dauerhafter SSH-Zugang mit libsshHS

Die Anwendungsvorschau 0.1.0 verwendet die Bibliotheken aus HotStone 0.12.0-beta.3. Der Linux-Dienst öffnet eine Shell unter dem tatsächlichen Linux-Konto. Jedes Terminal bekommt eine eigene Sitzung. Beim Abmelden schließt sich diese Sitzung. Der systemd-Socket nimmt weitere Anmeldungen an.

Die folgenden Schritte richten den Zugang von einem Windows-PC zu deinem bestehenden Linux-Konto ein. Für Linux steht derselbe Client als Debian-Paket bereit. Für die Einrichtung brauchst du einmalig einen bereits vertrauenswürdigen Weg, um zwei öffentliche Schlüssel und das Serverpaket zu übertragen. Verwende dafür deine bestehende Administrationsverbindung. Halte sie während der Einrichtung geöffnet.

## 1. Client auf dem PC vorbereiten

Entpacke `hotstone-client-0.1.0-preview.1-r3-windows-x64.zip` in einen Ordner in deinem Windows-Benutzerprofil. Das Paket enthält die Windows-x64-Laufzeit und die Kryptobibliotheken. Öffne dort PowerShell.

```powershell
.\hotstone.cmd keygen "$HOME\hotstone-id"
```

Wähle die Passphrase für deinen privaten Schlüssel. Kopiere **nur `hotstone-id.pub`** in dein Linux-Home-Verzeichnis auf dem Server. Die Datei `hotstone-id` bleibt auf deinem PC. Wer bereits einen eigenen Ed25519-Clientschlüssel auf dem PC hat, kann dessen vorhandenes Schlüsselpaar verwenden.

Unter Debian 13 amd64 installierst du auf dem Client das lokale `hotstone-client_0.1.0~preview.1-3_amd64.deb` mit `sudo apt install ./hotstone-client_0.1.0~preview.1-3_amd64.deb`. Es benötigt `libsshhs-client1` aus dem eingerichteten beta.3-APT-Repository. Verwende dort `hotstone` anstelle von `.\hotstone.cmd`.

## 2. Listener auf dem Server einrichten

Kopiere `hotstone-login_0.1.0~preview.1-3_amd64.deb` ebenfalls in dein Linux-Home-Verzeichnis. Melde dich über deinen bisherigen SSH-Zugang **direkt als das gewünschte Linux-Konto** an. Das Paket benötigt `libsshhs-server1` aus dem beta.3-Repository, Python mit `cryptography` und systemd. **Der TCP-Port ist im Bereich 1 bis 65535 frei konfigurierbar.** Wähle einen freien Port auf der gewünschten Adresse. Für den Parallelbetrieb mit OpenSSH bietet sich z. B. 2223 an. Port 22 ist ebenfalls möglich, sobald die Adresse und der Port dafür frei sind. Die folgende Einrichtung übernimmt den bereits geprüften Hostschlüssel aus deinem Labor.

```bash
cd "$HOME"
sudo apt install ./hotstone-login_0.1.0~preview.1-3_amd64.deb
read -r client_ip client_port server_ip server_port <<< "$SSH_CONNECTION"
read -rp 'Gewünschter TCP-Port: ' port
printf 'Lokale Serveradresse: %s\n' "$server_ip"
hotstone-login-setup --listen "$server_ip" --port "$port" \
  --authorize "$HOME/hotstone-id.pub" --host-key "$HOME/hotstone-lab/host_ed25519"
```

Verwende für `--listen` die lokale IP-Adresse der Netzwerkschnittstelle, über die du den Server erreichen möchtest. Das Beispiel übernimmt sie aus deiner bestehenden SSH-Verbindung in Bash. An einer lokalen Konsole gibst du die Adresse direkt an. Ohne `--listen` bindet der Dienst an `127.0.0.1`. Bei einem neuen Server ohne vorhandenen Hostschlüssel lässt du die Option `--host-key` weg. Die Einrichtung erzeugt dann einen dauerhaften Hostschlüssel. `--authorize` setzt den einen zugelassenen öffentlichen Clientschlüssel für dieses Konto.

```bash
sudo hotstone-login-listen --user "$(id -un)" --listen "$server_ip" --port "$port"
sudo systemctl daemon-reload
sudo systemctl enable --now hotstone-login.socket
systemctl is-active hotstone-login.socket
systemctl is-enabled hotstone-login.socket
ss -ltn "sport = :$port"
```

Erwartet werden `active`, `enabled` und die gewählte Listen-Adresse. Der Systemdienstmanager bindet den Port und startet bei jeder Verbindung einen Worker mit den Rechten des gewählten Linux-Kontos. Damit funktionieren auch Ports unter 1024. Der aktivierte Socket startet beim Booten unabhängig von einer Benutzeranmeldung. Um später Port oder Adresse zu ändern, wiederhole `sudo hotstone-login-listen` mit den neuen Werten, anschließend `sudo systemctl daemon-reload` und `sudo systemctl restart hotstone-login.socket`. Aktualisiere das Clientprofil mit `--update`. Bei einer Firewall oder Cloud-Sicherheitsgruppe muss der gewählte TCP-Port vom vorgesehenen Client oder VPN aus erreichbar sein.

## 3. Serveridentität auf dem PC hinterlegen

Kopiere die **öffentliche** Datei `~/.config/hotstone-login/host_ed25519.pub` über deinen bestehenden Zugang als `hotstone-host.pub` in dein Windows-Home. Lies den Fingerabdruck aus der vertrauenswürdigen Serverkonsole bzw. deiner bisherigen Verbindung ab. Bei der Übernahme deines vorhandenen Hostschlüssels muss er mit dessen bekanntem Fingerabdruck übereinstimmen.

```powershell
$serverName = Read-Host "Erreichbarer DNS-Name oder IP deines Servers"
$linuxUser = Read-Host "Dein Linux-Benutzername"
$port = [int](Read-Host "Auf dem Server eingerichteter TCP-Port")
$hostPin = Read-Host "Auf dem Server verifizierter SHA256-Fingerabdruck"
.\hotstone.cmd profile arbeit --host $serverName --port $port --user $linuxUser --identity "$HOME\hotstone-id" --host-key "$HOME\hotstone-host.pub" --fingerprint $hostPin
.\hotstone.cmd shell arbeit
```

Prüfe mit `whoami`, `pwd` und `tty` das Konto, das Home-Verzeichnis und das Terminal. Öffne ein zweites PC-Terminal und melde dich erneut an. Nach `exit` kannst du dich jederzeit mit demselben Profil wieder verbinden. Das gespeicherte Profil enthält den erwarteten Hostschlüssel. Bei einem Wechsel verweigert der Client die Anmeldung. Einen verifizierten Schlüsselwechsel speicherst du bewusst mit `profile ... --update`.

## Tägliche Befehle

Führe diese Beispiele auf dem PC aus. Beim Aufruf von `exec` erhält die Remote-Shell die angegebene Zeichenfolge. Der Client gibt den Exitcode des entfernten Befehls zurück.

```powershell
.\hotstone.cmd shell arbeit
.\hotstone.cmd exec arbeit 'uname -a && id'
.\hotstone.cmd ls arbeit
.\hotstone.cmd put arbeit .\bericht.txt bericht.txt
.\hotstone.cmd get arbeit bericht.txt .\bericht-kopie.txt
```

SFTP stellt dein Linux-Home-Verzeichnis als `/` bereit. `mkdir`, `mv`, `rm` und `rmdir` arbeiten darin. Ein Upload unter einem bereits belegten Namen meldet einen Fehler. Für einen gewollten atomaren Austausch verwende `put arbeit --replace .\bericht.txt bericht.txt`. Ein Download ersetzt das lokale Ziel erst nach erfolgreicher Übertragung. Bei einem Verbindungsabbruch kann ein unvollständiger Upload als `.hotstone-upload-…` im Zielordner liegen. Das ursprüngliche Ziel bleibt in diesem Fall erhalten. Der SFTP-Dateizugriff unterstützt reguläre Dateien und Verzeichnisse innerhalb desselben Dateisystems. Shell und Befehle haben die normalen Linux-Rechte des Kontos.

## Dienstbetrieb

### Pakete aus den Quellen bauen

Für den Paketbau unter Linux werden `dpkg-deb`, Python ab Version 3.11 und das freigegebene Windows-x64-Client-SDK benötigt. Lege das Rollenarchiv und seine geprüfte `SHA256SUMS` unter `output/sdk/0.12.0-beta.3` ab. Lege die in `RUNTIME_FILES` aufgeführten Windows-Laufzeitdateien unter `build/login-wheels` ab. `python3 tools/package_login.py` prüft die Eingaben und erzeugt die zwei Debian-Pakete, das Windows-Client-ZIP und die zugehörigen SHA-256-Werte unter `output/login`.

### Zusätzlicher Listener für feste TCP-Weiterleitungen

Auf einem HotStone-Server ab Paketrevision 3 kannst du für jede erlaubte Weiterleitung einen eigenen persistenten SSH-Listener einrichten. Beispiel für eine Anwendung, die auf dem VPS unter `127.0.0.1:8080` erreichbar ist. `2224` ist ein Beispiel für einen freien zusätzlichen SSH-Port. `SERVER_IP` ist die lokale IP, an der der VPS diesen SSH-Port annehmen soll.

~~~bash
sudo hotstone-login-listen --user "$(id -un)" --listen SERVER_IP --port 2224 --forward direct 127.0.0.1 8080
sudo systemctl daemon-reload
sudo systemctl enable --now hotstone-forward-2224.socket
~~~

Für eine entfernte Weiterleitung wähle einen weiteren freien SSH-Port und `--forward remote 127.0.0.1 PORT` für den erlaubten Loopback-Port auf dem Server. Verwende den zusätzlichen Listener mit einem SSH-Client, der den gewünschten Weiterleitungskanal unterstützt. Die Login-Shell und SFTP bleiben über den eingerichteten Login-Port erreichbar.

### Linux-Dienst verwalten

Der Systemdienst startet für jede Verbindung einen Prozess unter dem ausgewählten Benutzerkonto. Schlüsselprüfung und SSH-Protokoll laufen auf beiden Seiten mit libsshHS. Nach der Anmeldung startet der Dienst die in der Linux-Kontodatenbank eingetragene Shell, für SFTP seinen eigenen Dateidienst. OpenSSH wird für diese Verbindungen auf keiner der beiden Seiten benötigt.

Mit `sudo journalctl -u 'hotstone-login@*.service' -n 40` siehst du die Verbindungsprotokolle. `sudo systemctl disable --now hotstone-login.socket` beendet die Annahme neuer Verbindungen und deaktiviert den Autostart. Um laufende Sitzungen zu beenden, verwende `sudo systemctl stop 'hotstone-login@*.service'`. Die Anmeldung über den bisherigen administrativen Zugang erlaubt die Wiederherstellung oder den Wechsel eines gesperrten Client-Schlüssels.

Der Lieferumfang richtet sich an ein vorhandenes normales Linux-Konto mit einem zugelassenen Ed25519-Clientschlüssel. Zum Umfang gehören Login-Shell mit PTY, Befehle, Standardein- und -ausgabe, Fehlerausgabe, Exitstatus und SFTP. Wer PAM-Anmeldung, mehrere Schlüssel oder Benutzer hinter einem Listener, SSH-Agent- oder X11-Weiterleitungen, ProxyJump oder OpenSSH-Konfigurationsdateien verwendet, braucht für diese Arbeitsabläufe weiterhin eine andere Lösung. Die Vorschau hat keine Produktionsfreigabe. Prüfe deinen Zugang von einem zweiten Terminal und nach einem geplanten Neustart, bevor du über die Ablösung des bisherigen Administrationszugangs entscheidest.
