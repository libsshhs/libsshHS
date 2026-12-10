# Prüfnachweis für das eigenständige libsshHS-SDK und die Loginpakete

Am 10. Dezember 2026 wurden die aus diesem Quellstand erzeugten Pakete für libsshHS 0.12.0-beta.3 (ABI 1) geprüft. Das kombinierte SDK enthält dieselben nativen Client- und Serverbibliotheken wie die vier Rollenarchive. Sein SHA-256-Wert lautet `ba18008c766b6d7935007dc6138235c841116120a65e86b7e5aaacbbbca8e061`.

| Fall | Rolle und Plattform | Befehl | Beobachtetes Ergebnis |
|---|---|---|---|
| SDK-01 | Client und Server, Windows x64 | `python tools/package_sdk_bundle.py` und `python tests/sdk_bundle.py` | CMake und MSVC bauten einen externen C/C++-Verbraucher. Hostschlüsselprüfung, Anmeldung und zwei Verbindungen mit je zwei Kanälen bestanden. Beide Python-Signierer lieferten unabhängig prüfbare Ed25519-Signaturen und wiesen die Verwendung nach der Freigabe zurück. |
| SDK-02 | Client und Server, Ubuntu 24.04 x86-64 | `python3 tests/sdk_bundle.py --cmake-wheel PFAD_ZUM_CMAKE_WHEEL` | CMake und GCC bauten den Verbraucher aus demselben SDK. Sitzungen, Kanalprüfung und beide Python-Signierer bestanden. |
| LOGIN-01 bis LOGIN-08, LOGIN-11 | Linux-Dienst und Linux-/Windows-CLI, Ubuntu 24.04 mit systemd in WSL und Windows x64 | `python3 tools/package_login.py` und als Testadministrator `python3 tests/login_service.py --account TESTKONTO --windows --idle 6` | Login-Shell mit PTY, Größenänderung, Exitstatus, parallele Sitzungen, erneute Anmeldung, Schlüsselprüfung, Portwechsel und SFTP bestanden. Linux übertrug 320.123 Byte und Windows 196.864 Byte. Die erste Shell blieb während der weiteren Anmeldungen bedienbar. |
| LOGIN-09, LOGIN-10 | Paketinstallation und Interoperabilität, isoliertes Debian 13.8 amd64 | `unshare --mount --net --propagation private python3 tests/login_debian.py DEBIAN_ROOTFS --native-debs DEB_VERZEICHNIS` | Die Pakete ließen sich mit dpkg installieren. Ein gewöhnliches Konto erreichte zweimal seinen Dienst auf Port 22. Auch Befehlsausführung und der SFTP-Dateirundlauf mit dem HotStone-Client gegen OpenSSH bestanden. |

Die Loginprüfungen verwendeten temporäre Schlüssel, einen lokalen Gegenpart und für den Debian-Lauf ein wegwerfbares Overlay. Die Wiederholungsbefehle setzen die gebauten Pakete unter `output/login` und das kombinierte SDK unter `output/sdk` voraus. [SDK bauen](SDK.md) · [Loginpakete bauen](Anleitung.md#pakete-aus-den-quellen-bauen)
