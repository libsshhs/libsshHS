# libsshHS für eigene Anwendungen

Dieses SDK enthält die nativen SSH-2-Bibliotheken für **Client und Server** in Version **0.12.0-beta.3**, ABI **1**, für Linux x86-64 und Windows x64. Der öffentliche C-Header `include/libsshHS.h` ist auch aus C++ nutzbar. Anwendungen können eine Rolle oder beide laden. Der native Code stammt bytegleich aus den vier Release-SDKs. Zu diesem Bündel gehören eine CMake-Paketkonfiguration und die zusätzliche Python-Anbindung `python/libsshhs.py`.

## Einbinden mit CMake

Entpacke das SDK in ein eigenes Verzeichnis. Ein Projekt mit eigener `main.c` kann die Bibliotheken so einbinden.

```cmake
cmake_minimum_required(VERSION 3.16)
project(mein_ssh_programm LANGUAGES C)
find_package(libsshHS CONFIG REQUIRED COMPONENTS client server)
add_executable(mein_ssh_programm main.c)
target_link_libraries(mein_ssh_programm PRIVATE libsshHS::client libsshHS::server)
```

```c
#include <stdio.h>
#include <libsshHS.h>

int main(void) {
    printf("Client %s, Server %s\n", libsshHS_client_version(), libsshHS_server_version());
    return libsshHS_client_abi_version() != LIBSSHHS_ABI_VERSION ||
           libsshHS_server_abi_version() != LIBSSHHS_ABI_VERSION;
}
```

Konfiguriere mit `cmake -S . -B build -DCMAKE_PREFIX_PATH="/absoluter/Pfad/zum/SDK"` und baue mit `cmake --build build`. Unter Windows verwende einen x64-MSVC-kompatiblen Compiler und liefere die benötigten DLLs aus `windows-x64/bin` bei deiner Anwendung mit. Unter Linux benötigt der Prozess die Bibliotheken in `linux-x64/lib` und die OpenSSL-3-Laufzeit mit `libcrypto.so.3`. Auf Debian 13 stellen `libsshhs-client1` und `libsshhs-server1` die nativen Laufzeitbibliotheken bereit.

## Eine echte Verbindung bedienen

1. Deine Anwendung öffnet als Client eine TCP-Verbindung zum gewünschten Host und Port. Als Server bindet sie den gewählten Port und nimmt Verbindungen an. Jeder Transport bekommt einen eigenen Kontext aus `libsshHS_client_new` oder `libsshHS_server_new`. Der Listener kann während aktiver Sitzungen weitere Verbindungen annehmen.
2. Der Client registriert mit `libsshHS_client_add_session` die gewünschten Shell-, Exec- oder Subsystemkanäle. Der Server aktiviert mit `libsshHS_server_set_session_handler` die Ereignisse für diese Dienste. `libsshHS_config` enthält den Benutzernamen und die öffentlichen Schlüssel. Der Client hinterlegt den unabhängig geprüften Hostschlüssel für das betreffende Ziel. `*_start` beginnt den SSH-Austausch.
3. Rufe `*_next` auf und beantworte das angeforderte Ereignis mit `*_reply`. Bei `READ` liefert die Anwendung empfangene Bytes. Bei `WRITE` schreibt sie den gesamten Block. Für `SIGN` stellt sie eine Signatur bereit. Die Bibliothek kann mit `*_key_import` und `*_key_sign` selbst Ed25519-Schlüsseldateien verwenden. Begrenze die Zeit bis zur abgeschlossenen Authentifizierung einschließlich blockierender Ein-/Ausgabe.
4. Nach erfolgreicher Anmeldung erhält der Server unter anderem `CHANNEL_PTY`, `CHANNEL_SERVICE` und `CHANNEL_STDIN`. Die Anwendung entscheidet anhand des authentifizierten Kontos, welche Betriebssystemdienste sie öffnet. Sie liefert stdout, stderr und den Exitstatus zurück. `CHANNEL_FINISHED` beendet einen einzelnen Kanal. Der Kontext gehört zum Transport und wird bei dessen Ende freigegeben. Der Listener lebt unabhängig davon weiter.

Der Header beschreibt die Besitzregeln, Längen, Rückgabewerte und Ereignisdaten jeder Rolle. Er enthält außerdem die Schnittstellen für SFTP v3, parallele Kanäle, Zertifikate, Sicherheits-Schlüssel, Rekeying sowie TCP-, Unix-Socket- und Agent-Weiterleitungen. Die Konfigurationsprofile und ihre zulässigen Kombinationen stehen bei den jeweiligen Funktionen.

## Python-Anbindung

Nimm das Verzeichnis `python` in den Modulpfad deiner Anwendung auf. `libsshhs.Library("client", pfad)` bzw. `libsshhs.Library("server", pfad)` lädt die betreffende native Bibliothek. Ein Objekt kann nacheinander oder gleichzeitig voneinander unabhängige Verbindungen bedienen. Pro `run` wird ein eigener nativer Kontext erzeugt. Die Anwendung übergibt Socket-Lese-/Schreibfunktionen, einen Signierer und einen Handler für Kanalereignisse. `sftp=True` wählt das native SFTP-Profil. Der C-Header bietet den gesamten Funktionsumfang. Die Python-Anbindung deckt Sitzungen und SFTP sowie auf dem Server einen wählbaren TCP-Endpunkt mit `forward=(kind, address_bytes, port)` ab.

## SDK aus den Rollenpaketen bauen

Lege die vier freigegebenen Rollenarchive für Windows und Linux sowie ihre geprüfte Datei `SHA256SUMS` unter `output/sdk/0.12.0-beta.3` ab. Führe im Quellbaum `python tools/package_sdk_bundle.py` aus. Das Archiv `libsshHS-0.12.0-beta.3-SDK-standalone.zip` enthält beide nativen Rollen, den C-Header, die CMake-Ziele, die Python-Anbindung und Lizenzen. Auf Windows und Linux prüft `python tests/sdk_bundle.py` das entpackte Archiv mit einem externen C/C++-Programm und Python. Dafür werden Compiler, CMake und das Python-Modul `cryptography` benötigt.
