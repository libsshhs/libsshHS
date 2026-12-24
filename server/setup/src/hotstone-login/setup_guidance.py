"""Local-PC instructions and self-contained, guarded command blocks.

No command from this module is executed on the server. The explicit local OS
choice is independent of the software carrying the server's SSH session.
"""
import ipaddress
import re
import shlex
import textwrap

from setup_i18n import tr

TERMINALS = ("windows", "linux", "macos", "posix")
_ACTIONS = ("", "switch-openssh", "confirm", "rollback-openssh")


def destination(value):
    """Return a reachable address safe to use as an SSH destination."""
    if not isinstance(value, str):
        raise ValueError(tr("Eine vom PC erreichbare IP-Adresse oder einen DNS-Namen angeben.",
                            "Enter an IP address or DNS name your computer can reach."))
    host = value.strip()
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        labels = host.removesuffix(".").split(".")
        if (len(host) > 253 or not all(re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", label)
                                      for label in labels) or host.rstrip(".").lower().endswith(".localhost")
                or host.rstrip(".").lower() == "localhost" or re.fullmatch(r"[0-9.]+", host)):
            raise ValueError(tr("Eine vom PC erreichbare IP-Adresse oder einen DNS-Namen angeben.",
                                "Enter an IP address or DNS name your computer can reach.")) from None
        return host
    address = getattr(address, "ipv4_mapped", None) or address
    if address.is_loopback or address.is_unspecified or address.is_multicast or address.is_link_local or "%" in host:
        raise ValueError(tr("Eine vom PC erreichbare Adresse wählen oder lokal testen.",
                            "Enter an address reachable from your computer, or select local testing."))
    return str(address)


def remote_host(settings):
    try:
        return destination(settings.destination or settings.address)
    except ValueError:
        return ""


def _terminal(terminal):
    if terminal not in TERMINALS:
        raise ValueError(tr("Das lokale Betriebssystem muss windows, linux oder macos sein.",
                            "The local operating system must be windows, linux or macos."))
    return terminal


def local_window(terminal):
    return {
        "windows": tr("Fenster B | Lokaler Windows-PC | Windows PowerShell (PS-Prompt)",
                      "Window B | Your Windows PC | Windows PowerShell (PS prompt)"),
        "linux": tr("Fenster B | Lokaler Linux-PC | Terminal", "Window B | Your Linux computer | Terminal"),
        "macos": tr("Fenster B | Lokaler Mac | Terminal", "Window B | Your Mac | Terminal"),
        "posix": tr("Fenster B | Lokaler Linux-PC oder Mac | Terminal", "Window B | Your Linux or macOS computer | Terminal"),
    }[_terminal(terminal)]


def _psquote(value):
    return "'" + value.replace("'", "''") + "'"


def _render(template, **values):
    result = textwrap.dedent(template).strip()
    for key, value in values.items():
        result = result.replace("@@" + key + "@@", str(value))
    return result


def _key_messages():
    return {
        "missing": tr("ssh-keygen fehlt auf diesem lokalen Computer. Den OpenSSH-Client bereitstellen und den Block erneut ausführen.",
                      "ssh-keygen is missing on this local computer. Make the OpenSSH client available, then repeat this block."),
        "taken": tr("Dieser Dateiname ist bereits belegt:", "This file name is already in use:"),
        "choice": tr("USE eingeben, um diesen privaten Schlüssel zu verwenden, oder einen neuen Dateinamen ohne Pfad angeben: ",
                     "Type USE to reuse this private key, or enter a new file name without a path: "),
        "filename": tr("Nur Buchstaben, Ziffern, Punkt, Unterstrich oder Bindestrich; mit Buchstabe/Ziffer beginnen.",
                       "Use letters, digits, dot, underscore or hyphen; start with a letter or digit."),
        "path": tr("Vollständiger Pfad des privaten Schlüssels auf diesem Computer (ohne .pub): ",
                   "Full path of the private key on this computer (without .pub): "),
        "badpath": tr("Keine lesbare private Schlüsseldatei ausgewählt. Block mit dem richtigen Pfad wiederholen.",
                      "No readable private key file selected. Repeat the block with the correct path."),
        "failed": tr("Schlüsselerzeugung oder Schlüsselprüfung fehlgeschlagen. Es wird kein Schlüssel übernommen.",
                     "Key generation or verification failed. No key is accepted."),
        "ed25519": tr("Für HotStone einen entsperrbaren Ed25519-Schlüssel auswählen.",
                      "Choose an Ed25519 key that you can unlock for HotStone."),
        "mismatch": tr("Die .pub-Datei passt nicht zum privaten Schlüssel. Dateien prüfen; es wurde nichts überschrieben.",
                       "The .pub file does not match the private key. Check your files; nothing was overwritten."),
        "selected": tr("Privater Schlüssel bleibt auf diesem Computer:", "Private key stays on this computer:"),
        "public": tr("Öffentlicher Schlüssel — nur diese Zeile zum Server übertragen:",
                     "Public key — transfer only this line to the server:"),
        "copied": tr("Öffentlicher Schlüssel kopiert. In Fenster A einfügen und Enter drücken.",
                     "Public key copied. Paste it in Window A and press Enter."),
        "manual": tr("Die Zeile mit ssh-ed25519 manuell kopieren und in Fenster A einfügen.",
                     "Manually copy the line starting with ssh-ed25519 and paste it in Window A."),
        "passphrase": tr("Neue Schlüssel-Passphrase (mindestens 12 Zeichen): ",
                         "New key passphrase (at least 12 characters): "),
        "repeat": tr("Passphrase wiederholen: ", "Repeat passphrase: "),
        "short": tr("Die Passphrasen müssen übereinstimmen und 12 bis 128 Zeichen lang sein.",
                    "Passphrases must match and contain 12 to 128 characters."),
        "missing_tools": tr("Für geschützte Schlüssel werden die lokalen Standardwerkzeuge stty, mktemp, mkfifo, iconv, wc und link benötigt.",
                            "Protected keys need the standard local utilities stty, mktemp, mkfifo, iconv, wc and link."),
        "tty": tr("Die Passphrase muss im lokalen interaktiven Terminal eingegeben werden. Den Block dort erneut einfügen.",
                  "Enter the passphrase in your local interactive terminal. Paste this block there again."),
    }


def key_script(terminal, create, key_name="hotstone-server"):
    """One block to run on the chosen local PC, never on the server.

    Subshell/script-block scope makes failure exits safe. Existing files require
    an explicit USE choice; the installer never silently replaces them.
    """
    terminal = _terminal(terminal)
    if type(create) is not bool:
        raise TypeError("create must be true or false")
    if not isinstance(key_name, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,95}", key_name):
        raise ValueError(tr("Ungültiger Schlüsseldateiname.", "Invalid key file name."))
    messages = _key_messages()
    if terminal == "windows":
        return _powershell_key(create, key_name, messages)
    return _posix_key(terminal, create, key_name, messages)


def _posix_key(terminal, create, name, messages, compare_only=False):
    if create:
        select = _render(r'''
    hotstone_key="$HOME/.ssh/@@name@@"
    mkdir -p "$HOME/.ssh" || exit 1
    while [ -e "$hotstone_key" ] || [ -L "$hotstone_key" ] || [ -e "$hotstone_key.pub" ] || [ -L "$hotstone_key.pub" ]; do
        printf '%s %s\n' @@taken@@ "$hotstone_key"
        printf '%s' @@choice@@
        IFS= read -r hotstone_choice || exit 1
        case "$hotstone_choice" in
            USE) if [ -f "$hotstone_key" ] && [ -r "$hotstone_key" ]; then break; fi ;;
            ''|[!a-zA-Z0-9]*|*[!a-zA-Z0-9_.-]*) printf '%s\n' @@filename@@ ;;
            *) hotstone_key="$HOME/.ssh/$hotstone_choice" ;;
        esac
    done
    if [ ! -e "$hotstone_key" ] && [ ! -L "$hotstone_key" ]; then
        @@generate@@
        hotstone_created=yes
    fi''', name=name, generate=_posix_generate(messages), **{k: shlex.quote(v) for k, v in messages.items()})
    else:
        select = _render(r'''
    printf '%s' @@path@@
    IFS= read -r hotstone_key || exit 1''', path=shlex.quote(messages["path"]))
    clipboard = "hotstone_copied=no"
    if terminal == "linux":
        clipboard += r'''
    if [ -n "${WAYLAND_DISPLAY:-}" ] && command -v wl-copy >/dev/null 2>&1; then
        if printf '%s\n' "$hotstone_public" | wl-copy; then hotstone_copied=yes; fi
    fi
    if [ "$hotstone_copied" = no ] && [ -n "${DISPLAY:-}" ]; then
        if command -v xclip >/dev/null 2>&1; then
            if printf '%s\n' "$hotstone_public" | xclip -selection clipboard; then hotstone_copied=yes; fi
        elif command -v xsel >/dev/null 2>&1; then
            if printf '%s\n' "$hotstone_public" | xsel --clipboard --input; then hotstone_copied=yes; fi
        fi
    fi'''
    elif terminal == "macos":
        clipboard += r'''
    if command -v pbcopy >/dev/null 2>&1; then
        if printf '%s\n' "$hotstone_public" | pbcopy; then hotstone_copied=yes; fi
    fi'''
    report = r'''printf '%s\n' "$hotstone_info"'''
    if not compare_only:
        report += "\n    " + _render(r'''

    printf '%s\n' @@public@@ "$hotstone_public"
    @@clipboard@@
    if [ "$hotstone_copied" = yes ]; then printf '%s\n' @@copied@@; else printf '%s\n' @@manual@@; fi
''', clipboard=clipboard, **{k: shlex.quote(v) for k, v in messages.items()})
    return _render(r'''
(
    umask 077
    if ! command -v ssh-keygen >/dev/null 2>&1; then printf '%s\n' @@missing@@ >&2; exit 1; fi
    hotstone_created=no
    @@select@@
    case "$hotstone_key" in /*) ;; *) printf '%s\n' @@badpath@@ >&2; exit 1 ;; esac
    if [ ! -f "$hotstone_key" ] || [ ! -r "$hotstone_key" ]; then printf '%s\n' @@badpath@@ >&2; exit 1; fi
    if [ "$hotstone_created" = yes ]; then
        IFS= read -r hotstone_public < "$hotstone_key.pub" || { printf '%s\n' @@failed@@ >&2; exit 1; }
    else
        hotstone_public=$(ssh-keygen -y -f "$hotstone_key") || { printf '%s\n' @@failed@@ >&2; exit 1; }
    fi
    case "$hotstone_public" in 'ssh-ed25519 '*) ;; *) printf '%s\n' @@ed25519@@ >&2; exit 1 ;; esac
    hotstone_info=$(printf '%s\n' "$hotstone_public" | ssh-keygen -E sha256 -lf -) || { printf '%s\n' @@failed@@ >&2; exit 1; }
    hotstone_pin=$(printf '%s\n' "$hotstone_info" | awk 'NR == 1 {print $2}')
    if [ -e "$hotstone_key.pub" ] || [ -L "$hotstone_key.pub" ]; then
        hotstone_saved=$(ssh-keygen -E sha256 -lf "$hotstone_key.pub") || { printf '%s\n' @@mismatch@@ >&2; exit 1; }
        hotstone_saved_pin=$(printf '%s\n' "$hotstone_saved" | awk 'NR == 1 {print $2}')
        if [ "$hotstone_saved_pin" != "$hotstone_pin" ]; then printf '%s\n' @@mismatch@@ >&2; exit 1; fi
    fi
    printf '%s %s\n' @@selected@@ "$hotstone_key"
    @@report@@
)''', select=select, report=report, **{k: shlex.quote(v) for k, v in messages.items()})


def _posix_generate(messages):
    """Use a private FIFO for OpenSSH askpass; never put secrets in arguments.

    This relies only on utilities supplied by Linux/macOS, not a local Python
    installation. The helper file contains code only. Secret bytes stay in the
    local shell and the FIFO, which is deleted when this block exits.
    """
    return _render(r"""
        for hotstone_tool in stty mktemp mkfifo iconv wc link; do
            if ! command -v "$hotstone_tool" >/dev/null 2>&1; then printf '%s\n' @@missing_tools@@ >&2; exit 1; fi
        done
        # Clear any inherited export attributes before assigning a secret.
        unset hotstone_passphrase hotstone_repeat
        hotstone_secret_directory=''
        hotstone_tty_state=''
        hotstone_publish_pending=no
        hotstone_cleanup() {
            if [ -n "$hotstone_tty_state" ]; then stty "$hotstone_tty_state" <&8 2>/dev/null || :; fi
            hotstone_passphrase=''
            hotstone_repeat=''
            if [ "$hotstone_publish_pending" = yes ] && [ -n "$hotstone_secret_directory" ]; then
                # Remove only links to the files just created by this block.
                if [ "$hotstone_key" -ef "$hotstone_secret_directory/key" ]; then rm -f -- "$hotstone_key"; fi
                if [ "$hotstone_key.pub" -ef "$hotstone_secret_directory/key.pub" ]; then rm -f -- "$hotstone_key.pub"; fi
            fi
            [ -z "$hotstone_secret_directory" ] || rm -rf -- "$hotstone_secret_directory"
        }
        trap 'hotstone_cleanup' 0
        trap 'exit 130' HUP INT TERM
        if ! { exec 8<>/dev/tty; } 2>/dev/null; then printf '%s\n' @@tty@@ >&2; exit 1; fi
        hotstone_tty_state=$(stty -g <&8) || exit 1
        while :; do
            stty -echo <&8 || exit 1
            printf '%s' @@passphrase@@ >&8
            IFS= read -r hotstone_passphrase <&8 || exit 1
            printf '\n%s' @@repeat@@ >&8
            IFS= read -r hotstone_repeat <&8 || exit 1
            printf '\n' >&8
            stty "$hotstone_tty_state" <&8 || exit 1
            case "$hotstone_passphrase" in *"$(printf '\r')"*) hotstone_passphrase='' ;; esac
            if [ "$hotstone_passphrase" = "$hotstone_repeat" ] && printf '%s' "$hotstone_passphrase" | iconv -f UTF-8 -t UTF-32LE >/dev/null 2>&1; then
                hotstone_bytes=$(printf '%s' "$hotstone_passphrase" | iconv -f UTF-8 -t UTF-32LE 2>/dev/null | wc -c)
                hotstone_characters=$((hotstone_bytes / 4))
                if [ "$hotstone_characters" -ge 12 ] && [ "$hotstone_characters" -le 128 ]; then break; fi
            fi
            hotstone_passphrase=''
            hotstone_repeat=''
            printf '%s\n' @@short@@ >&8
        done
        hotstone_secret_directory=$(mktemp -d "$HOME/.ssh/.hotstone-keygen.XXXXXXXXXX") || exit 1
        chmod 0700 "$hotstone_secret_directory" || exit 1
        mkfifo -m 0600 "$hotstone_secret_directory/first.pipe" "$hotstone_secret_directory/repeat.pipe" || exit 1
        cat > "$hotstone_secret_directory/askpass.sh" <<'HOTSTONE_ASKPASS'
#!/bin/sh
unset hotstone_phrase
case "$1" in
    'Enter passphrase '*|'Enter passphrase:'|'Enter passphrase: ') hotstone_fifo="$HOTSTONE_SECRET_DIRECTORY/first.pipe" ;;
    'Enter same passphrase again:'*) hotstone_fifo="$HOTSTONE_SECRET_DIRECTORY/repeat.pipe" ;;
    *) exit 1 ;;
esac
IFS= read -r hotstone_phrase < "$hotstone_fifo" || exit 1
printf '%s\n' "$hotstone_phrase"
hotstone_phrase=''
HOTSTONE_ASKPASS
        chmod 0700 "$hotstone_secret_directory/askpass.sh" || exit 1
        exec 9<> "$hotstone_secret_directory/first.pipe" || exit 1
        exec 7<> "$hotstone_secret_directory/repeat.pipe" || exit 1
        # Separate FIFOs prevent a shell's buffered read from consuming the
        # second reply. Each holds at most 513 UTF-8 bytes including newline.
        printf '%s\n' "$hotstone_passphrase" >&9 || exit 1
        printf '%s\n' "$hotstone_passphrase" >&7 || exit 1
        hotstone_repeat=''
        if ! LC_ALL=C SSH_ASKPASS_REQUIRE=force DISPLAY=hotstone-askpass \
             SSH_ASKPASS="$hotstone_secret_directory/askpass.sh" HOTSTONE_SECRET_DIRECTORY="$hotstone_secret_directory" \
             ssh-keygen -q -t ed25519 -f "$hotstone_secret_directory/key" </dev/null; then
            printf '%s\n' @@failed@@ >&2
            exit 1
        fi
        # An askpass failure must never publish an unencrypted key. Prove both
        # that empty input fails and the entered passphrase unlocks this key.
        if SSH_ASKPASS_REQUIRE=never ssh-keygen -y -P '' -f "$hotstone_secret_directory/key" </dev/null >/dev/null 2>&1; then
            printf '%s\n' @@failed@@ >&2
            exit 1
        fi
        printf '%s\n' "$hotstone_passphrase" >&9 || exit 1
        hotstone_passphrase=''
        hotstone_unlocked=$(LC_ALL=C SSH_ASKPASS_REQUIRE=force DISPLAY=hotstone-askpass \
             SSH_ASKPASS="$hotstone_secret_directory/askpass.sh" HOTSTONE_SECRET_DIRECTORY="$hotstone_secret_directory" \
             ssh-keygen -y -f "$hotstone_secret_directory/key" </dev/null) || { printf '%s\n' @@failed@@ >&2; exit 1; }
        hotstone_unlock_info=$(printf '%s\n' "$hotstone_unlocked" | ssh-keygen -E sha256 -lf -) || { printf '%s\n' @@failed@@ >&2; exit 1; }
        hotstone_saved_info=$(ssh-keygen -E sha256 -lf "$hotstone_secret_directory/key.pub") || { printf '%s\n' @@failed@@ >&2; exit 1; }
        hotstone_unlock_pin=$(printf '%s\n' "$hotstone_unlock_info" | awk '{print $2}')
        hotstone_saved_pin=$(printf '%s\n' "$hotstone_saved_info" | awk '{print $2}')
        if [ -z "$hotstone_unlock_pin" ] || [ "$hotstone_unlock_pin" != "$hotstone_saved_pin" ]; then printf '%s\n' @@mismatch@@ >&2; exit 1; fi
        exec 9>&-
        exec 7>&-
        # link(1) performs one no-replacement link(2), including when a path
        # became a directory. Staging shares the destination filesystem.
        hotstone_publish_pending=yes
        link "$hotstone_secret_directory/key" "$hotstone_key" || { printf '%s\n' @@taken@@ >&2; exit 1; }
        link "$hotstone_secret_directory/key.pub" "$hotstone_key.pub" || { printf '%s\n' @@taken@@ >&2; exit 1; }
        hotstone_publish_pending=no
        hotstone_cleanup
        hotstone_secret_directory=''
        hotstone_tty_state=''
        exec 8>&-
        trap - 0 HUP INT TERM
""", **{key: shlex.quote(value) for key, value in messages.items()})

def _powershell_key(create, name, messages, compare_only=False):
    if create:
        select = _render(r'''
        $HotStoneKey = Join-Path $HOME '.ssh\@@name@@'
        [IO.Directory]::CreateDirectory((Split-Path -Parent $HotStoneKey)) | Out-Null
        while ((Test-HotStonePath $HotStoneKey) -or (Test-HotStonePath "$HotStoneKey.pub")) {
            Write-Host (@@taken@@ + ' ' + $HotStoneKey)
            $HotStoneChoice = Read-Host @@choice@@
            if ($HotStoneChoice -ceq 'USE' -and (Test-Path -LiteralPath $HotStoneKey -PathType Leaf)) { break }
            if ($HotStoneChoice -cmatch '^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,95}$' -and $HotStoneChoice -cne 'USE') {
                $HotStoneKey = Join-Path $HOME ".ssh\$HotStoneChoice"
            } else { Write-Host @@filename@@ }
        }
        if (-not (Test-HotStonePath $HotStoneKey)) {
            @@generate@@
            $HotStoneCreated = $true
        }''', name=name, generate=_powershell_generate(messages), **{k: _psquote(v) for k, v in messages.items()})
    else:
        select = _render(r'''
        $HotStoneKey = (Read-Host @@path@@).Trim().Trim('"')''', path=_psquote(messages["path"]))
    report = ""
    if not compare_only:
        report = _render(r'''
        Write-Host @@public@@
        Write-Output $HotStonePublic
        try {
            Set-Clipboard -Value $HotStonePublic -ErrorAction Stop
            Write-Host @@copied@@
        } catch { Write-Host @@manual@@ }
''', **{k: _psquote(v) for k, v in messages.items()})
    return _render(r'''
& {
    $ErrorActionPreference = 'Stop'
    function Test-HotStonePath([string]$Path) {
        return $null -ne (Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue)
    }
    try {
        $HotStoneKeygenCommand = Get-Command ssh-keygen.exe -CommandType Application -ErrorAction SilentlyContinue
        if (-not $HotStoneKeygenCommand) { throw @@missing@@ }
        $HotStoneKeygen = $HotStoneKeygenCommand.Source
        $HotStoneCreated = $false
        @@select@@
        if (-not [IO.Path]::IsPathRooted($HotStoneKey) -or -not (Test-Path -LiteralPath $HotStoneKey -PathType Leaf)) { throw @@badpath@@ }
        if ($HotStoneCreated) {
            $HotStonePublic = (Get-Content -LiteralPath "$HotStoneKey.pub" -Raw).Trim()
        } else {
            $HotStonePublic = & $HotStoneKeygen -y -f $HotStoneKey
            if ($LASTEXITCODE -ne 0) { throw @@failed@@ }
            $HotStonePublic = "$HotStonePublic".Trim()
        }
        if ($HotStonePublic -cnotmatch '^ssh-ed25519 [A-Za-z0-9+/]+={0,2}( .*)?$') { throw @@ed25519@@ }
        $HotStoneInfo = $HotStonePublic | & $HotStoneKeygen -E sha256 -lf -
        if ($LASTEXITCODE -ne 0) { throw @@failed@@ }
        $HotStonePin = ("$HotStoneInfo" -split '\s+')[1]
        if (Test-HotStonePath "$HotStoneKey.pub") {
            $HotStoneSaved = & $HotStoneKeygen -E sha256 -lf "$HotStoneKey.pub"
            if ($LASTEXITCODE -ne 0) { throw @@mismatch@@ }
            $HotStoneSavedPin = ("$HotStoneSaved" -split '\s+')[1]
            if ($HotStoneSavedPin -cne $HotStonePin) { throw @@mismatch@@ }
        }
        Write-Host (@@selected@@ + ' ' + $HotStoneKey)
        Write-Host $HotStoneInfo
        @@report@@
    } catch { Write-Host $_.Exception.Message -ForegroundColor Red; return }
}''', select=select, report=report, **{k: _psquote(v) for k, v in messages.items()})


def _powershell_generate(messages):
    """Validate new passphrases and prove encryption before publishing a key.

    Windows OpenSSH receives UTF-8 bytes over a redirected standard input, with
    no console and no askpass fallback. Incompatible implementations fail the
    subsequent unlock/empty-passphrase checks and never publish an unproven key.
    Native Windows acceptance remains a required platform test.
    """
    return _render(r'''
            function Invoke-HotStoneKeyTool([string[]]$Arguments, [string]$InputText) {
                $HotStoneProcess = $null
                $HotStoneStarted = $false
                $HotStoneWriter = $null
                try {
                    $HotStoneStart = New-Object Diagnostics.ProcessStartInfo
                    $HotStoneStart.FileName = $HotStoneKeygen
                    $HotStoneStart.UseShellExecute = $false
                    $HotStoneStart.CreateNoWindow = $true
                    $HotStoneStart.RedirectStandardInput = $true
                    $HotStoneStart.RedirectStandardOutput = $true
                    $HotStoneStart.RedirectStandardError = $true
                    $HotStoneStart.EnvironmentVariables['SSH_ASKPASS_REQUIRE'] = 'never'
                    $HotStoneStart.EnvironmentVariables.Remove('SSH_ASKPASS')
                    if ($HotStoneStart.PSObject.Properties['ArgumentList']) {
                        foreach ($HotStoneArgument in $Arguments) { $HotStoneStart.ArgumentList.Add($HotStoneArgument) }
                    } else {
                        # Every supplied path ends in a filename, not a trailing
                        # backslash; Windows filenames cannot contain a quote.
                        $HotStoneQuoted = foreach ($HotStoneArgument in $Arguments) {
                            if ($HotStoneArgument.Contains('"')) { throw @@failed@@ }
                            '"' + $HotStoneArgument + '"'
                        }
                        $HotStoneStart.Arguments = $HotStoneQuoted -join ' '
                    }
                    $HotStoneProcess = New-Object Diagnostics.Process
                    $HotStoneProcess.StartInfo = $HotStoneStart
                    if (-not $HotStoneProcess.Start()) { throw @@failed@@ }
                    $HotStoneStarted = $true
                    $HotStoneOutputTask = $HotStoneProcess.StandardOutput.ReadToEndAsync()
                    $HotStoneErrorTask = $HotStoneProcess.StandardError.ReadToEndAsync()
                    $HotStoneWriter = [IO.StreamWriter]::new($HotStoneProcess.StandardInput.BaseStream, [Text.UTF8Encoding]::new($false))
                    $HotStoneWriter.Write($InputText)
                    $HotStoneWriter.Dispose()
                    $HotStoneWriter = $null
                    if (-not $HotStoneProcess.WaitForExit(30000)) {
                        $HotStoneProcess.Kill()
                        $HotStoneProcess.WaitForExit()
                        throw @@failed@@
                    }
                    $HotStoneOutput = $HotStoneOutputTask.GetAwaiter().GetResult()
                    $null = $HotStoneErrorTask.GetAwaiter().GetResult()
                    return [PSCustomObject]@{ ExitCode = $HotStoneProcess.ExitCode; Output = $HotStoneOutput }
                } catch {
                    if ($HotStoneStarted) {
                        try { if (-not $HotStoneProcess.HasExited) { $HotStoneProcess.Kill(); $HotStoneProcess.WaitForExit() } } catch { }
                    }
                    throw @@failed@@
                } finally {
                    if ($HotStoneWriter) { $HotStoneWriter.Dispose() }
                    if ($HotStoneProcess) { $HotStoneProcess.Dispose() }
                    $InputText = $null
                }
            }
            $HotStoneGenerateDirectory = $null
            $HotStonePassphrase = $null
            try {
                while ($true) {
                    $HotStoneFirst = $null
                    $HotStoneSecond = $null
                    $HotStoneFirstPtr = [IntPtr]::Zero
                    $HotStoneSecondPtr = [IntPtr]::Zero
                    $HotStoneFirstText = $null
                    $HotStoneSecondText = $null
                    try {
                        $HotStoneFirst = Read-Host @@passphrase@@ -AsSecureString
                        $HotStoneSecond = Read-Host @@repeat@@ -AsSecureString
                        $HotStoneFirstPtr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($HotStoneFirst)
                        $HotStoneSecondPtr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($HotStoneSecond)
                        $HotStoneFirstText = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($HotStoneFirstPtr)
                        $HotStoneSecondText = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($HotStoneSecondPtr)
                        $HotStoneLength = [Text.UTF32Encoding]::new($false, $false, $true).GetByteCount($HotStoneFirstText) / 4
                        if ($HotStoneLength -ge 12 -and $HotStoneLength -le 128 -and $HotStoneFirstText -ceq $HotStoneSecondText -and $HotStoneFirstText -notmatch '[\r\n\x00]') {
                            $HotStonePassphrase = $HotStoneFirstText
                            break
                        }
                        Write-Host @@short@@
                    } finally {
                        if ($HotStoneFirstPtr -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($HotStoneFirstPtr) }
                        if ($HotStoneSecondPtr -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($HotStoneSecondPtr) }
                        if ($HotStoneFirst) { $HotStoneFirst.Dispose() }
                        if ($HotStoneSecond) { $HotStoneSecond.Dispose() }
                        $HotStoneFirstText = $null
                        $HotStoneSecondText = $null
                    }
                }
                $HotStoneCandidate = Join-Path (Split-Path -Parent $HotStoneKey) ('.hotstone-keygen-' + [Guid]::NewGuid().ToString('N'))
                if (Test-HotStonePath $HotStoneCandidate) { throw @@failed@@ }
                $HotStoneOwner = [Security.Principal.WindowsIdentity]::GetCurrent().User
                $HotStoneAcl = New-Object Security.AccessControl.DirectorySecurity
                $HotStoneAcl.SetAccessRuleProtection($true, $false)
                $HotStoneAcl.SetOwner($HotStoneOwner)
                $HotStoneRule = New-Object Security.AccessControl.FileSystemAccessRule($HotStoneOwner, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
                $HotStoneAcl.AddAccessRule($HotStoneRule)
                if ([Environment]::Version.Major -ge 5) {
                    [IO.FileSystemAclExtensions]::Create([IO.DirectoryInfo]::new($HotStoneCandidate), $HotStoneAcl)
                } else {
                    [IO.Directory]::CreateDirectory($HotStoneCandidate, $HotStoneAcl) | Out-Null
                }
                $HotStoneGenerateDirectory = $HotStoneCandidate
                $HotStoneStaged = Join-Path $HotStoneGenerateDirectory 'key'
                $HotStoneResult = Invoke-HotStoneKeyTool -Arguments @('-q', '-t', 'ed25519', '-f', $HotStoneStaged) -InputText ($HotStonePassphrase + "`n" + $HotStonePassphrase + "`n")
                if ($HotStoneResult.ExitCode -ne 0) { throw @@failed@@ }
                $HotStoneUnlock = Invoke-HotStoneKeyTool -Arguments @('-y', '-f', $HotStoneStaged) -InputText ($HotStonePassphrase + "`n")
                $HotStoneEmpty = Invoke-HotStoneKeyTool -Arguments @('-y', '-P', '', '-f', $HotStoneStaged) -InputText ''
                if ($HotStoneUnlock.ExitCode -ne 0 -or $HotStoneEmpty.ExitCode -eq 0) { throw @@failed@@ }
                $HotStoneSavedPublic = (Get-Content -LiteralPath "$HotStoneStaged.pub" -Raw).Trim()
                $HotStoneExpectedPublic = (($HotStoneSavedPublic -split '\s+')[0..1] -join ' ')
                $HotStoneUnlockedPublic = $HotStoneUnlock.Output.Trim()
                if ($HotStoneUnlockedPublic -match '[\r\n]' -or $HotStoneUnlockedPublic -cnotmatch '^ssh-ed25519 [A-Za-z0-9+/]+={0,2}( .*)?$') { throw @@failed@@ }
                $HotStoneActualPublic = (($HotStoneUnlockedPublic -split '\s+')[0..1] -join ' ')
                if ($HotStoneExpectedPublic -cnotmatch '^ssh-ed25519 [A-Za-z0-9+/]+={0,2}$' -or $HotStoneActualPublic -cne $HotStoneExpectedPublic) { throw @@failed@@ }
                if ((Test-HotStonePath $HotStoneKey) -or (Test-HotStonePath "$HotStoneKey.pub")) { throw @@taken@@ }
                $HotStoneCreatedHash = (Get-FileHash -LiteralPath $HotStoneStaged -Algorithm SHA256).Hash
                [IO.File]::Move($HotStoneStaged, $HotStoneKey)
                try {
                    [IO.File]::Move("$HotStoneStaged.pub", "$HotStoneKey.pub")
                } catch {
                    if ((Test-Path -LiteralPath $HotStoneKey -PathType Leaf) -and (Get-FileHash -LiteralPath $HotStoneKey -Algorithm SHA256).Hash -ceq $HotStoneCreatedHash) {
                        Remove-Item -LiteralPath $HotStoneKey -Force
                    }
                    throw @@failed@@
                }
            } catch {
                # Never echo native output or an exception carrying user data.
                throw @@failed@@
            } finally {
                $HotStonePassphrase = $null
                if ($HotStoneGenerateDirectory -and (Test-Path -LiteralPath $HotStoneGenerateDirectory)) {
                    Remove-Item -LiteralPath $HotStoneGenerateDirectory -Recurse -Force -ErrorAction SilentlyContinue
                }
            }
''', **{key: _psquote(value) for key, value in messages.items()})


def key_instructions(terminal, create, *, compare_only=False):
    """Backward-compatible CLI guidance; the wizard can display key_script."""
    print("\n" + local_window(terminal))
    if terminal == "windows":
        print(tr("Auf dem PC Start öffnen, Windows PowerShell eingeben und Enter drücken.",
                 "On your PC, open Start, type Windows PowerShell and press Enter."))
    elif terminal == "macos":
        print(tr("Auf dem Mac Terminal über Programme > Dienstprogramme oder Spotlight öffnen.",
                 "On your Mac, open Terminal from Applications > Utilities or Spotlight."))
    else:
        print(tr("Auf dem lokalen Computer ein neues Terminal öffnen.", "Open a new Terminal on your local computer."))
    print(tr("Fenster A mit dem Server-Setup geöffnet lassen. Den gesamten folgenden Block in Fenster B einfügen.",
             "Keep the server setup in Window A open. Paste the entire block below in Window B."))
    print(tr("Privater Schlüssel und Passphrase bleiben auf dem lokalen Computer. Niemals auf dem Server eingeben.",
             "The private key and its passphrase stay on your local computer. Never enter them on the server."))
    if create:
        print(tr("Eine Passphrase mit 12 bis 128 Zeichen zweimal verdeckt eingeben. Neue Schlüssel bleiben damit passphrasengeschützt.",
                 "Enter a passphrase of 12 to 128 characters twice using the hidden prompts. New keys remain passphrase-protected."))
    if compare_only:
        print(tr("Der öffentliche Schlüssel ist bereits hinterlegt. Nur die SHA256-Fingerabdrücke vergleichen.",
                 "The public key is already installed. Compare only the SHA256 fingerprints."))
    if compare_only:
        _terminal(terminal)
        messages = _key_messages()
        print(_powershell_key(create, "hotstone-server", messages, True) if terminal == "windows"
              else _posix_key(terminal, create, "hotstone-server", messages, True))
    else:
        print(key_script(terminal, create))


def canonical_host_key(value):
    """Accept exactly one Ed25519 public key, never a path or a key comment."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    if not isinstance(value, str) or not value or len(value) > 16384 or any(ch in value for ch in "\r\n\0"):
        raise ValueError(tr("Der öffentliche Hostschlüssel fehlt oder ist ungültig. Serveridentität im Setup erneut prüfen.",
                            "The public host key is missing or invalid. Review the server identity in setup."))
    try:
        if not value.strip().startswith("ssh-ed25519 "):
            raise ValueError("Expected a plain SSH Ed25519 host key.")
        key = serialization.load_ssh_public_key(value.strip().encode("ascii"))
        if not isinstance(key, Ed25519PublicKey):
            raise ValueError("Not Ed25519")
        return key.public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode("ascii")
    except (ValueError, TypeError, UnicodeError):
        raise ValueError(tr("Ein gültiger öffentlicher Ed25519-Hostschlüssel ist erforderlich.",
                            "A valid public Ed25519 host key is required.")) from None


def connection_script(settings, action="", expected="", host_public=""):
    """Local block with a private temporary known-hosts file and an exact pin.

    The pin is obtained from the installer over the existing trusted connection.
    The user's global known_hosts and client configuration are never rewritten.
    """
    terminal = _terminal(settings.terminal)
    if action not in _ACTIONS:
        raise ValueError(tr("Unbekannte Verbindungsaktion.", "Unknown connection action."))
    if expected and not re.fullmatch(r"SHA256:[a-zA-Z0-9+/]{43}", expected):
        raise ValueError(tr("Ungültiger gespeicherter Schlüsselfingerabdruck. Schlüssel im Setup erneut prüfen.",
                            "Invalid saved key fingerprint. Run setup again to review the key."))
    if (not isinstance(settings.user, str) or not re.fullmatch(r"[a-zA-Z_][a-zA-Z_0-9.-]*[$]?", settings.user)
            or type(settings.port) is not int or not 1 <= settings.port <= 65535):
        raise ValueError(tr("Ungültiges Benutzerkonto oder ungültiger SSH-Port.", "Invalid user account or SSH port."))
    host = remote_host(settings)
    if not host:
        raise ValueError(tr("Für den PC-Verbindungstest zuerst ein erreichbares Serverziel angeben.",
                            "Set a reachable server destination before testing a PC connection."))
    public = canonical_host_key(host_public)
    known_line = "hotstone-setup-pin " + public
    peer = settings.user + "@" + host
    command = ["-S", "none", "-o", "ControlMaster=no", "-o", "StrictHostKeyChecking=yes",
               "-o", "HostKeyAlias=hotstone-setup-pin", "-o", "HostKeyAlgorithms=ssh-ed25519",
               "-o", "GlobalKnownHostsFile=none", "-o", "IgnoreUnknown=KnownHostsCommand",
               "-o", "KnownHostsCommand=none",
               "-o", "VerifyHostKeyDNS=no", "-o", "UpdateHostKeys=no",
               "-o", "IdentitiesOnly=yes", "-o", "PreferredAuthentications=publickey",
               "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no"]
    if action:
        command.append("-tt")
    missing = tr("ssh oder ssh-keygen fehlt auf diesem lokalen Computer. OpenSSH-Client bereitstellen und erneut versuchen.",
                 "ssh or ssh-keygen is missing on this local computer. Make the OpenSSH client available and retry.")
    path = tr("Privater Schlüssel auf diesem Computer [Enter: .ssh/hotstone-server]: ",
              "Private key on this computer [Enter: .ssh/hotstone-server]: ")
    badkey = tr("Der private Schlüssel fehlt, ist ungültig oder passt nicht zum hinterlegten Fingerabdruck.",
                "The private key is missing, invalid or does not match the saved fingerprint.")
    failed = tr("Die SSH-Verbindung wurde mit einem Fehler beendet. Adresse, Fingerabdruck und Schlüssel prüfen.",
                "The SSH connection ended with an error. Check the address, fingerprint and key.")
    pinlabel = tr("PC-Schlüssel: ", "PC key: ")
    pinfailed = tr("Der geschützte Hostschlüssel-Abgleich konnte nicht vorbereitet werden. Verbindung nicht gestartet.",
                   "The protected host-key check could not be prepared. Connection was not started.")
    if terminal == "windows":
        args = " ".join(_psquote(value) for value in command)
        args += " -o 'UserKnownHostsFile=known_hosts' -i $HotStoneKey -p " + str(settings.port) + " " + _psquote(peer)
        if action:
            args += " " + _psquote("sudo hotstone-login-setup --" + action)
        check = " -or $HotStonePin -cne " + _psquote(expected) if expected else ""
        return _render(r'''
& {
    $ErrorActionPreference = 'Stop'
    $HotStonePinDirectory = $null
    try {
        $HotStoneSsh = Get-Command ssh.exe -CommandType Application -ErrorAction SilentlyContinue
        $HotStoneKeygen = Get-Command ssh-keygen.exe -CommandType Application -ErrorAction SilentlyContinue
        if (-not $HotStoneSsh -or -not $HotStoneKeygen) { throw @@missing@@ }
        $HotStoneKey = (Read-Host @@path@@).Trim().Trim('"')
        if (-not $HotStoneKey) { $HotStoneKey = Join-Path $HOME '.ssh\hotstone-server' }
        if (-not [IO.Path]::IsPathRooted($HotStoneKey) -or -not (Test-Path -LiteralPath $HotStoneKey -PathType Leaf)) { throw @@badkey@@ }
        $HotStoneInfo = & $HotStoneKeygen.Source -E sha256 -lf $HotStoneKey
        if ($LASTEXITCODE -ne 0) { throw @@badkey@@ }
        $HotStonePin = ("$HotStoneInfo" -split '\s+')[1]
        if (-not $HotStonePin@@check@@) { throw @@badkey@@ }
        Write-Host (@@pinlabel@@ + $HotStonePin)
        $HotStonePinCandidate = Join-Path ([IO.Path]::GetTempPath()) ('hotstone-hostpin-' + [Guid]::NewGuid().ToString('N'))
        if (Test-Path -LiteralPath $HotStonePinCandidate) { throw @@pinfailed@@ }
        $HotStoneOwner = [Security.Principal.WindowsIdentity]::GetCurrent().User
        $HotStoneAcl = New-Object Security.AccessControl.DirectorySecurity
        $HotStoneAcl.SetAccessRuleProtection($true, $false)
        $HotStoneAcl.SetOwner($HotStoneOwner)
        $HotStoneRule = New-Object Security.AccessControl.FileSystemAccessRule($HotStoneOwner, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $HotStoneAcl.AddAccessRule($HotStoneRule)
        if ([Environment]::Version.Major -ge 5) {
            [IO.FileSystemAclExtensions]::Create([IO.DirectoryInfo]::new($HotStonePinCandidate), $HotStoneAcl)
        } else {
            [IO.Directory]::CreateDirectory($HotStonePinCandidate, $HotStoneAcl) | Out-Null
        }
        $HotStonePinDirectory = $HotStonePinCandidate
        $HotStoneKnown = Join-Path $HotStonePinDirectory 'known_hosts'
        [IO.File]::WriteAllText($HotStoneKnown, @@known@@ + "`n", [Text.UTF8Encoding]::new($false))
        # A relative pin path avoids legacy PowerShell native-argument quoting
        # ambiguities for Windows usernames/temp paths containing spaces.
        Push-Location -LiteralPath $HotStonePinDirectory
        try {
            & $HotStoneSsh.Source @@args@@
            if ($LASTEXITCODE -ne 0) { throw @@failed@@ }
        } finally { Pop-Location }
    } catch { Write-Host $_.Exception.Message -ForegroundColor Red; return }
    finally {
        if ($HotStonePinDirectory -and (Test-Path -LiteralPath $HotStonePinDirectory)) {
            Remove-Item -LiteralPath $HotStonePinDirectory -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}''', missing=_psquote(missing), path=_psquote(path), badkey=_psquote(badkey), failed=_psquote(failed),
        pinlabel=_psquote(pinlabel), check=check, args=args, known=_psquote(known_line), pinfailed=_psquote(pinfailed))
    args = " ".join(shlex.quote(value) for value in command)
    args += ' -o "UserKnownHostsFile=\\\"$hotstone_known\\\"" -i "$hotstone_key" -p ' + str(settings.port) + " " + shlex.quote(peer)
    if action:
        args += " " + shlex.quote("sudo hotstone-login-setup --" + action)
    check = ' || [ "$hotstone_pin" != ' + shlex.quote(expected) + ' ]' if expected else ""
    return _render(r'''
(
    umask 077
    hotstone_pin_directory=''
    trap '[ -z "$hotstone_pin_directory" ] || rm -rf -- "$hotstone_pin_directory"' 0
    trap 'exit 130' HUP INT TERM
    if ! command -v ssh >/dev/null 2>&1 || ! command -v ssh-keygen >/dev/null 2>&1; then printf '%s\n' @@missing@@ >&2; exit 1; fi
    printf '%s' @@path@@
    IFS= read -r hotstone_key || exit 1
    if [ -z "$hotstone_key" ]; then hotstone_key="$HOME/.ssh/hotstone-server"; fi
    case "$hotstone_key" in /*) ;; *) printf '%s\n' @@badkey@@ >&2; exit 1 ;; esac
    if [ ! -f "$hotstone_key" ] || [ ! -r "$hotstone_key" ]; then printf '%s\n' @@badkey@@ >&2; exit 1; fi
    hotstone_info=$(ssh-keygen -E sha256 -lf "$hotstone_key") || { printf '%s\n' @@badkey@@ >&2; exit 1; }
    hotstone_pin=$(printf '%s\n' "$hotstone_info" | awk 'NR == 1 {print $2}')
    if [ -z "$hotstone_pin" ]@@check@@; then printf '%s\n' @@badkey@@ >&2; exit 1; fi
    printf '%s%s\n' @@pinlabel@@ "$hotstone_pin"
    hotstone_pin_directory=$(mktemp -d "${TMPDIR:-/tmp}/hotstone-hostpin.XXXXXXXXXX") || { printf '%s\n' @@pinfailed@@ >&2; exit 1; }
    case "$hotstone_pin_directory" in *'"'*|*'\'*|*'
'*) printf '%s\n' @@pinfailed@@ >&2; exit 1 ;; esac
    chmod 0700 "$hotstone_pin_directory" || exit 1
    hotstone_known="$hotstone_pin_directory/known_hosts"
    printf '%s\n' @@known@@ > "$hotstone_known" || exit 1
    ssh @@args@@ || { printf '%s\n' @@failed@@ >&2; exit 1; }
)''', missing=shlex.quote(missing), path=shlex.quote(path), badkey=shlex.quote(badkey), failed=shlex.quote(failed),
    pinlabel=shlex.quote(pinlabel), check=check, args=args, known=shlex.quote(known_line), pinfailed=shlex.quote(pinfailed))


def connection(settings, action="", expected="", host_public=""):
    """Emit one complete block while retaining the backend's established API."""
    if action not in _ACTIONS:
        raise ValueError(tr("Unbekannte Verbindungsaktion.", "Unknown connection action."))
    print(local_window(settings.terminal))
    if not remote_host(settings):
        print(tr("Eine neue HotStone-Verbindung mit der vom lokalen Computer erreichbaren Serveradresse öffnen.",
                 "Open a new HotStone connection using the reachable address of your server."))
        if action:
            print(tr("Im neuen Serverterminal ausführen: ", "At the new server prompt, run: ") +
                  "sudo hotstone-login-setup --" + action)
        return
    if settings.terminal == "windows" and expected:
        # Keep automatic upgrades and diagnostics in sync with the wizard.
        import base64
        import hashlib
        from setup_windows import connection_block
        public = canonical_host_key(host_public)
        digest = hashlib.sha256(base64.b64decode(public.split()[1])).digest()
        host = "SHA256:" + base64.b64encode(digest).decode().rstrip("=")
        block = connection_block(settings, dict(client=expected, host_public=public, host=host))
        if action in ("switch-openssh", "confirm"):
            print("1. Keep A open. If B still shows user@server:~$ type exit and press Enter.")
            print("2. Wait for PS C:\\...> on your PC. Type only the command after the label.")
            print("\n[B | PowerShell]  Connect-HotStone " + ("-Switch" if action == "switch-openssh" else "-Confirm") + "\n")
            print("3. Press Enter. Verify the destination and fingerprint against A.")
            print("   Only on an exact match type Y and press Enter. At the next prompt enter")
            print("\n[B | PowerShell]  " + ("SWITCH" if action == "switch-openssh" else "CONFIRM") + "\n")
            print("4. Press Enter. Wait for the server status and check the timer in A.")
            print("   Server action    sudo hotstone-login-setup --" + action)
            print("   Expected server fingerprint    " + host)
            return
        print("1. Keep this server window (A) open. On the PC press Windows + R.")
        print("   Type the command after the label. Press Enter. Wait for PS C:\\...> in B.")
        print("\n[PC | Run]  powershell -NoProfile\n")
        print("2. Back in A type the next command and press Enter.")
        print("\n[A | Setup]  sudo hotstone-login-setup --windows-verifier\n")
        print("   In A select everything from & { through the final } on its own line.")
        print("   Use Copy unless your terminal copies on selection. Avoid Ctrl+C in A.")
        print("3. In PowerShell (B) paste and press Enter. Wait for the automatic download and SHA-256 check.")
        print("   At [OK] Text verified, type LOAD and press Enter. Wait for [READY]. Stay in B.")
        print("4. In B type this at the PS prompt. Press Enter and unlock your key.")
        print("\n[B | PowerShell]  Use-HotStoneKey" + (" -Fido2" if getattr(settings, "require_fido2", False) else "") + "\n")
        print("5. In A copy this block the same way. In B use Paste and press Enter.")
        print("\n" + block + "\n")
        print("6. In B verify the server, user, port and host fingerprint against A.")
        print(host)
        print("   If all match, type Y and press Enter. Wait for the Linux prompt.")
        if action == "rollback-openssh":
            print("7. In B at the Linux prompt run this and press Enter.")
            print("\n[B | Linux]  sudo hotstone-login-setup --rollback-openssh\n")
        return
    print(tr("Den gesamten Block am lokalen PC-Prompt einfügen und Enter drücken.",
             "At the local PC prompt, paste the entire block and press Enter."))
    if expected:
        print(tr("Erwarteter PC-Schlüsselfingerabdruck: ", "Expected PC key fingerprint: ") + expected)
    print(tr("Der bekannte Server-Hostschlüssel wird automatisch und strikt geprüft. Bei Abweichung bricht SSH ab.",
             "The known server host key is checked automatically and strictly. SSH stops if it differs."))
    if action:
        print(tr("Die Passphrase entsperrt den lokalen Schlüssel; sudo fragt ggf. nach dem Passwort des Serverkontos.",
                 "The passphrase unlocks your local key; sudo may ask for the server account password."))
    print(connection_script(settings, action, expected, host_public))


def login_test(settings, pins, takeover=False):
    print("\n" + tr("PC-Login prüfen | Fenster B", "Test a real PC login | Window B"))
    if ipaddress.ip_address(settings.address).is_loopback:
        print(tr("Nur lokaler Test. Ein PC kann diesen Listener nicht erreichen. Für Fernzugriff im Setup eine Server-Schnittstelle wählen.",
                 "Local testing only. A PC cannot reach this listener. Choose a server interface in setup for remote access."))
        return
    print(tr("Fenster A geöffnet lassen. Ein serverseitiger Test prüft weder den PC-Schlüssel noch Firewall und Netzwerkweg.",
             "Keep Window A open. A server-side test cannot check your PC key, firewall or network route."))
    print(tr("Fest hinterlegter Server-Hostfingerabdruck: ", "Pinned server host fingerprint: ") + pins["host"])
    print(tr("Der Block übernimmt die Serveridentität aus diesem Setup. Bei Abweichung wird keine Verbindung aufgebaut.",
             "The block pins the server identity from this setup. A different key prevents the connection."))
    connection(settings, expected=pins["client"], host_public=pins.get("host_public", ""))
    print(tr("Im neuen Serverterminal id -un ausführen. Erwartetes Konto: ",
             "At the new server prompt, run id -un. Expected account: ") + settings.user)
    print("\n[B | Linux]  id -un\n")
    if settings.banner:
        print(tr("Der Serverbanner erscheint einmal vor der interaktiven Shell.",
                 "The server banner appears once before the interactive shell."))
    if takeover:
        print(tr("Vor der Deaktivierung von OpenSSH sudo -l ausführen und die Rechte für --switch-openssh und --confirm prüfen.",
                 "Before deactivating OpenSSH, run sudo -l and check permission for --switch-openssh and --confirm."))
        print("\n[B | Linux]  sudo -l\n")
        print(tr("Falls sudo scheitert oder die Rechte unklar sind, OpenSSH aktiv lassen.",
                 "If sudo fails or the permissions are unclear, keep OpenSSH active."))
    print(tr("Mit exit zum lokalen Terminal zurückkehren. Fenster A geöffnet lassen.",
             "Use exit to return to the local terminal. Keep Window A open."))
    print("\n[B | Linux]  exit\n")
    if settings.terminal == "windows":
        print("Wait for [OK] and PS C:\\...> in B before using Connect-HotStone again.")
    print(tr("Bei Permission denied (publickey) den lokalen privaten Schlüssel und diesen Fingerabdruck prüfen: ",
             "For Permission denied (publickey), check the local private key and this fingerprint: ") + pins["client"])


def status():
    from setup_config import ACTIVE, Settings
    from setup_service import SERVICE
    from setup_system import ctl
    print("\n" + tr("Serverstatus und Start beim Booten prüfen", "Verify server state and boot settings"))
    units = ("ssh.service", "ssh.socket", SERVICE, "hotstone-login-restore-openssh.service")
    print(f"{'Unit':42} {tr('Aktueller Zustand', 'Current state'):18} {tr('Boot-Einstellung', 'Boot setting')}")
    states = {}
    for unit in units:
        fields = ctl("show", unit, "-p", "LoadState", "-p", "ActiveState", "-p", "UnitFileState", check=False)
        info = dict(line.split("=", 1) for line in fields.splitlines() if "=" in line)
        active = "not installed" if info.get("LoadState") == "not-found" else info.get("ActiveState", "unknown")
        states[unit] = (active, info.get("UnitFileState") or "-")
        print(f"{unit:42} {active:18} {states[unit][1]}")
    print(tr("active bedeutet jetzt aktiv. enabled bedeutet automatischer Start beim Booten.",
             "active means running now. enabled means configured to start at boot."))
    if any(states[u][0] == "active" for u in units[:2]):
        print(tr("Debian OpenSSH ist weiterhin aktiv.", "Debian OpenSSH is still active."))
    else:
        print(tr("Nach bestätigter Übergabe sollten beide OpenSSH-Units und der Wiederherstellungsdienst inactive / disabled sein.",
                 "After a confirmed handover, both OpenSSH units and the restore service should be inactive / disabled."))
    if states[units[3]][1] == "enabled":
        print(tr("Automatische Wiederherstellung ist vorbereitet. Übergabe aus einer neuen Verbindung bestätigen oder die Wiederherstellung abwarten.",
                 "Recovery is armed. Confirm the handover from a fresh connection or wait for automatic restoration."))
        return
    active, boot = states[SERVICE]
    if active != "active":
        print(tr("HotStone lauscht nicht. Diese Sitzung offen lassen und sudo hotstone-login-setup --check ausführen.",
                 "HotStone is not listening. Keep this session open and run sudo hotstone-login-setup --check."))
    elif boot != "enabled":
        print(tr("HotStone ist nur für diesen Systemstart aktiv. Für den nächsten Neustart einen weiteren Zugang vorhalten.",
                 "HotStone is active for this boot only. Keep another access method for the next restart."))
    elif ACTIVE.exists() and ipaddress.ip_address(Settings.load(ACTIVE).address).is_loopback:
        print(tr("HotStone ist active / enabled, aber nur für lokale Tests erreichbar.",
                 "HotStone is active / enabled for local testing only."))
    else:
        print(tr("HotStone ist active / enabled. Den PC-Login prüfen, bevor die ursprüngliche Sitzung geschlossen wird.",
                 "HotStone is active / enabled. Test a PC login before closing the original session."))
        print(tr("Nach dem nächsten geplanten Neustart erneut verbinden und active / enabled prüfen.",
                 "After the next planned reboot, reconnect and check active / enabled again."))
    if not any(states[u][1] == "enabled" for u in units[:3]):
        print(tr("Kein aufgeführter SSH-Dienst ist beim Booten aktiviert. Konsole offen halten und die Boot-Einstellungen prüfen.",
                 "No listed SSH service is enabled at boot. Keep a console open and review the boot settings."))
    print("systemctl --no-pager show -p Id -p ActiveState -p UnitFileState " + " ".join(units))
