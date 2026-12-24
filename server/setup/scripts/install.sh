#!/bin/sh
# Private installer preview; build.py embeds the exact Debian package hashes.
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
src=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
lang=""
plain=""
color=""
automatic=no
check=no
expect=""
for argument do
    if [ "$expect" = lang ]; then lang=$argument; expect=""; continue; fi
    case "$argument" in
        --lang) expect=lang ;;
        --lang=*) lang=${argument#--lang=} ;;
        --plain) plain=--plain ;;
        --color=never) color=--no-color ;;
        --apply|--config|--config=*) automatic=yes ;;
        --check) check=yes ;;
        -h|--help)
            printf '%s\n' 'HotStone · Debian 13 amd64 · Preview 12-5' \
              './install.sh [--lang de|en] [--plain] [--check | --apply] [--config FILE]' \
              'Interaktiv starten / Start interactively: ./install.sh' \
              'Nur prüfen / Test only: ./install.sh --check' \
              'Kein automatisches OpenSSH-Abschalten / No unattended OpenSSH shutdown'
            exit 0 ;;
    esac
done
case "$lang" in ""|de|en) ;; *) printf '%s\n' 'Ungültige Sprache / Invalid language: de | en' >&2; exit 2 ;; esac
[ -z "$expect" ] || { printf '%s\n' '--lang benötigt de oder en / --lang requires de or en' >&2; exit 2; }
# Check every distributed file before executing the bundled language UI.
if [ ! -f "$src/SHA256SUMS" ] || ! (cd "$src" && sha256sum --strict -c SHA256SUMS >/dev/null); then
    printf '%s\n' 'Integritätsprüfung fehlgeschlagen. / Integrity check failed.' >&2
    exit 1
fi
if [ -z "$lang" ]; then
    if [ "$automatic" = yes ] || [ ! -t 0 ]; then
        if command -v python3 >/dev/null 2>&1 && python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))'; then
            lang=$(python3 -I -B "$src/select-language.py" --saved)
        else
            lang=en
        fi
    elif command -v python3 >/dev/null 2>&1 && python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))'; then
        lang=$(python3 -I -B "$src/select-language.py" $plain $color) || exit $?
    else
        # Minimal images can lack Python. Do not install anything before this choice.
        while :; do
            printf '%s\n' '' 'HOTSTONE SETUP · 1/9 · Sprache / Language' '1  Deutsch' '2  English' \
              'Enter = Bestätigen / Confirm · Ctrl+C = Abbrechen / Cancel' \
              'Die vollständige Befehlsleiste folgt nach der Vorbereitung.' \
              'The full command bar follows after preparation.'
            printf '%s' '1 / 2 [2]: '
            IFS= read -r answer || exit 130
            case "$answer" in 1|de) lang=de; break ;; 2|en|"") lang=en; break ;; esac
        done
    fi
fi
say() { if [ "$lang" = de ]; then printf '%s\n' "$1"; else printf '%s\n' "$2"; fi; }
if [ "$(id -u)" != 0 ]; then
    say 'Das Setup benötigt root-Rechte zum Einrichten von Konten und Diensten.' \
        'Setup requires root to configure users and services.'
    if ! command -v sudo >/dev/null 2>&1; then
        say 'Als root anmelden und ./install.sh erneut ausführen.' 'Log in as root and run ./install.sh again.' >&2
        exit 1
    fi
    exec sudo -- /bin/sh "$src/$(basename -- "$0")" --lang "$lang" "$@"
fi
say 'Schritt 1/9 · Server vorbereiten. Diese Verbindung geöffnet lassen.' \
    'Step 1/9 · This is Window A on the server. Keep it open. Wait for the next prompt.'
umask 022
. /etc/os-release
if [ "$ID" != debian ] || [ "$VERSION_ID" != 13 ] || [ "$(dpkg --print-architecture)" != amd64 ]; then
    say 'Dieses Paket benötigt Debian 13 auf amd64.' 'This package requires Debian 13 on amd64.' >&2
    exit 1
fi
if [ ! -d /run/systemd/system ]; then
    say 'Das Setup muss auf dem laufenden Zielserver mit systemd gestartet werden.' \
        'Run setup on the live target server running systemd.' >&2
    exit 1
fi
# This root-owned traversal directory contains public packages/code only.
# Serialize installers before deleting an abandoned, explicitly marked stage.
# No path from an older, unmarked installer is removed automatically.
stagebase=/var/lib/hotstone-installer
for directory in /var /var/lib "$stagebase"; do
    if [ ! -e "$directory" ] && [ ! -L "$directory" ]; then
        mkdir -m 0711 -- "$directory"
    fi
    if [ -L "$directory" ] || [ ! -d "$directory" ] || [ "$(stat -c %u -- "$directory")" != 0 ]; then
        say 'Unsicheres Setup-Arbeitsverzeichnis. Besitzer und Pfad prüfen.' \
            'Untrusted installer work directory. Check its owner and path.' >&2
        exit 1
    fi
    directory_mode=$(stat -c %a -- "$directory")
    if [ "$((0$directory_mode & 0022))" -ne 0 ]; then
        say 'Das Setup-Arbeitsverzeichnis darf nicht gruppen- oder allgemein beschreibbar sein.' \
            'The installer work directory must not be group- or world-writable.' >&2
        exit 1
    fi
done
if ! command -v flock >/dev/null 2>&1; then
    say 'flock fehlt. Das Debian-Paket util-linux bereitstellen und erneut starten.' \
        'flock is missing. Install the Debian util-linux package and retry.' >&2
    exit 1
fi
lock="$stagebase/installer.lock"
if [ -e "$lock" ] || [ -L "$lock" ]; then
    if [ -L "$lock" ] || [ ! -f "$lock" ] || [ "$(stat -c %u -- "$lock")" != 0 ] || [ "$(stat -c %h -- "$lock")" != 1 ]; then
        say 'Unsichere Setup-Sperrdatei.' 'Untrusted installer lock file.' >&2
        exit 1
    fi
    lock_mode=$(stat -c %a -- "$lock")
    if [ "$((0$lock_mode & 0077))" -ne 0 ]; then
        say 'Die Setup-Sperrdatei muss root-privat sein.' 'The installer lock file must be private to root.' >&2
        exit 1
    fi
fi
umask 077
exec 9>"$lock"
if ! flock -n 9; then
    say 'Ein anderes HotStone-Setup läuft bereits. Dieses zuerst beenden.' \
        'Another HotStone setup is already running. Finish it first.' >&2
    exit 1
fi
for previous in "$stagebase"/stage.*; do
    [ -e "$previous" ] || [ -L "$previous" ] || continue
    [ ! -L "$previous" ] && [ -d "$previous" ] || continue
    [ "$(stat -c %u -- "$previous")" = 0 ] || continue
    previous_mode=$(stat -c %a -- "$previous")
    [ "$((0$previous_mode & 0022))" -eq 0 ] || continue
    marker="$previous/.hotstone-stage-v1"
    [ ! -L "$marker" ] && [ -f "$marker" ] || continue
    [ "$(stat -c %u -- "$marker")" = 0 ] && [ "$(stat -c %h -- "$marker")" = 1 ] || continue
    [ "$(stat -c %a -- "$marker")" = 600 ] || continue
    [ "$(cat -- "$marker")" = 'HotStone installer staging v1' ] || continue
    rm -rf -- "$previous"
done
stage=$(mktemp -d "$stagebase/stage.XXXXXXXX")
printf '%s\n' 'HotStone installer staging v1' > "$stage/.hotstone-stage-v1"
trap 'rm -rf -- "$stage"' EXIT
trap 'say "Setup unterbrochen. Verbindung geöffnet lassen und Setup erneut starten." "Setup interrupted. Keep the connection open and run setup again." >&2; exit 130' HUP INT TERM
chmod 0711 "$stage"
umask 022
mkdir "$stage/rollback"
while read -r digest file; do
    cp -- "$src/$file" "$stage/$file"
    if ! (cd "$stage" && printf '%s  %s\n' "$digest" "$file" | sha256sum --strict -c - >/dev/null); then
        say 'Paketprüfsumme stimmt nicht überein.' 'Package checksum does not match.' >&2
        exit 1
    fi
done <<'PACKAGES'
@PACKAGE_HASHES@
PACKAGES
missing=""
for pkg in python3 python3-cryptography openssh-client passwd sudo libssl3t64 libgcc-s1 libc6 \
           libpam0g libpam-modules libpam-runtime libpam-systemd libpam-lastlog2 libpam-wtmpdb wtmpdb libseccomp2 util-linux systemd; do
    if [ "$(dpkg-query -W -f='${db:Status-Status}' "$pkg" 2>/dev/null || true)" != installed ]; then
        missing="$missing $pkg"
    fi
done
if [ -n "$missing" ]; then
    say "Benötigte Debian-Pakete:$missing" "Required Debian packages:$missing"
    if [ "$check" = yes ]; then
        say 'Vor einem reinen Prüflauf die Voraussetzungen bereitstellen:' 'Install the prerequisites before a test-only run:' >&2
        printf '%s\n' "apt-get update && apt-get install$missing" >&2
        exit 1
    fi
    if [ "$automatic" = no ]; then
        if [ -t 0 ] && command -v python3 >/dev/null 2>&1 && python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))'; then
            python3 -I -B "$src/select-language.py" $plain $color "$lang" --packages $missing || exit $?
        else
            say '1. Fehlende Pakete für den Dienst bleiben bei Abbruch installiert.' \
                '1. These packages support SSH login and session recording. They remain if you cancel later.'
            say '2. J und Enter installiert diese Pakete aus den Debian-Quellen. Enter beendet das Setup. [j/N]' \
                '2. In Window A, type Y and press Enter to install from Debian sources. Enter alone stops setup. [y/N]'
            IFS= read -r answer || exit 130
            case "$answer" in j|J|ja|y|Y|yes|Yes) ;; *) exit 130 ;; esac
        fi
    fi
    if ! find /var/lib/apt/lists -maxdepth 1 -name '*_Packages*' -print -quit 2>/dev/null | grep -q .; then
        say 'Debian-Paketlisten werden aktualisiert.' 'Updating Debian package indexes.'
        apt-get -o APT::Update::Error-Mode=any update
    fi
    # $missing is assembled exclusively from the literal package list above.
    if ! apt-get -y --no-install-recommends --no-remove install $missing; then
        say 'Die Installation der Voraussetzungen ist fehlgeschlagen. Ausgabe prüfen und erneut starten.' \
            'Prerequisite installation failed. Review the output and run setup again.' >&2
        exit 1
    fi
    say 'Voraussetzungen installiert. Diese bleiben auch bei einem späteren Setup-Abbruch erhalten.' \
        'Prerequisites installed. They remain installed if setup is cancelled later.'
fi
say 'Alle Paketprüfsummen sind korrekt. Das interaktive Setup startet.' \
    'All package checksums match. Wait in Window A for the next step.'
mkdir "$stage/root"
for package in "$stage"/*.deb; do dpkg-deb -x "$package" "$stage/root"; done
/usr/bin/python3 -I -B "$stage/root/usr/lib/hotstone-login/installer.py" --bundle "$stage" --lang "$lang" "$@"
