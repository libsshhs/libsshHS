"""Produce the fixed Windows session and the public, per-installation data.

The installer is the source of trust. Never interpolate a destination or any
other per-server value into the PowerShell source or into the verifier.
"""
from functools import lru_cache
import base64
import hashlib
from pathlib import Path
import re

import setup_guidance

WINDOWS = Path(__file__).with_name("windows")
# Set in the installer, independently of any text from the clipboard or copy
# page. A changed adapter must be reviewed and pinned again before export.
SESSION_SHA256 = "301BFFB1E29BC99849A7CDC681DFAF2DD1303427DA75B050335D801860F91954"
SESSION_FILE = "windows-session-12-2.txt"
SESSION_URL = "https://docs.libsshhs.org/guides/hotstone/" + SESSION_FILE

# Both copy screens must leave all 20 verifier lines selectable on an 80x24 terminal.
_COPY_TITLE = "1. [A | Setup]  Select the code below. Use Copy if needed. No Ctrl+C."


@lru_cache(maxsize=1)
def session_source():
    template = (WINDOWS / "HotStone.psm1.in").read_text(encoding="ascii")
    console = (WINDOWS / "KeyConsole.cs").read_text(encoding="ascii")
    marker = "// @HOTSTONE_KEY_CONSOLE@"
    if template.count(marker) != 1 or "\n'@" in console:
        raise ValueError("Invalid Windows session source.")
    text = template.replace(marker, console.rstrip("\n")).rstrip("\n")
    if hashlib.sha256(text.encode("ascii")).hexdigest().upper() != SESSION_SHA256:
        raise ValueError("Windows session source changed. Check the setup files before continuing.")
    return text


def verifier(offline=False, *, standalone=False):
    """A trusted installer pins the bytes. LOAD is always a separate decision."""
    if offline:
        status = "Offline mode. Select the Windows helper on this PC."
        failure = "Cannot read file"
        source = rf"""$p=(Read-Host '[B | PC] Full path to {SESSION_FILE}').Trim('"')
$b=[IO.File]::ReadAllBytes($p)"""
    else:
        status = "Downloading helper and checking SHA-256. Please wait."
        failure = "Download failed"
        source = r"""Add-Type -AssemblyName System.Net.Http;$h=[Net.Http.HttpClientHandler]::new()
$h.AllowAutoRedirect=$false;$x=[Net.Http.HttpClient]::new($h)
$x.Timeout='00:00:25';$x.MaxResponseContentBufferSize=65536
$u='@URL@'
try{$b=$x.GetByteArrayAsync($u).GetAwaiter().GetResult()}finally{$x.Dispose()}"""
    retry = "Check your PC and retry." if standalone else "In A type R then Enter."
    ready = ("[B | PC] Stay in PowerShell for the next command." if standalone
             else "[A | Setup] Type READY and press Enter.")
    return r"""& { Write-Host '[B] @STATUS@'
$pin='@DIGEST@'
try{$ErrorActionPreference='Stop';$why='@FAILURE@'
@SOURCE@
$a=[Security.Cryptography.SHA256]::Create();try{$f=$a.ComputeHash($b)
}finally{$a.Dispose()};$why='Wrong SHA-256'
if([BitConverter]::ToString($f).Replace('-','') -cne $pin){throw $why}
$s=[Text.Encoding]::ASCII.GetString($b);$why='Load failed';Write-Host ''
do{$c=Read-Host '[OK] Text verified. [B] LOAD to run, V to view, Enter stops'
if($c -ceq 'V'){$s.Split([char]10) | Out-Host -Paging}}while($c -ceq 'V')
if($c -cne 'LOAD'){Write-Host 'Cancelled. @RETRY@';return}
$m=New-Module -Name HotStone -ScriptBlock ([scriptblock]::Create($s))
Import-Module -Global -ModuleInfo $m -Force
Write-Host '[READY] @READY@'
}catch{Write-Host "[STOP] $why. @RETRY@"}
}""".replace("@SOURCE@", source).replace("@DIGEST@", SESSION_SHA256).replace(
        "@URL@", SESSION_URL).replace("@STATUS@", status).replace("@FAILURE@", failure).replace(
        "@READY@", ready).replace("@RETRY@", retry)


def connection_data(settings, pins):
    """Validate a target and canonicalize its two public key lines."""
    host = setup_guidance.destination(settings.destination or settings.address)
    if (type(settings.port) is not int or not 1 <= settings.port <= 65535
            or not isinstance(settings.user, str)
            or not re.fullmatch(r"[a-zA-Z_][a-zA-Z_0-9.-]*\$?", settings.user)):
        raise ValueError("Invalid login account or port.")
    login = pins["client"]
    if not isinstance(login, str) or not re.fullmatch(r"SHA256:[a-zA-Z0-9+/]{43}", login):
        raise ValueError("Missing or invalid login fingerprint.")
    public = setup_guidance.canonical_host_key(pins["host_public"])
    blob = public.split()[1]
    digest = hashlib.sha256(base64.b64decode(blob, validate=True)).digest()
    fingerprint = "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")
    if pins["host"] != fingerprint:
        raise ValueError("The server key and fingerprint disagree. Stop and verify the host identity.")
    # Quote a literal '$' suffix. An address or account can never supply code.
    user = f"'{settings.user}'" if settings.user.endswith("$") else settings.user
    literal = f"'{host}'" if ":" in host else host
    command = f"Connect-HotStone -Server {literal} -Port {settings.port} -User {user}"
    if len(command) > 76:
        command = f"Connect-HotStone -Port {settings.port} -User {user}"
    return command, f"LOGIN {login}\nHOST {blob}"


def connection_block(settings, pins):
    """Use a quoted here-string. Only validated single-line public data is included."""
    _, data = connection_data(settings, pins)
    host = setup_guidance.destination(settings.destination or settings.address)
    if not re.fullmatch(r"[A-Za-z0-9.:-]{1,253}", host):
        raise ValueError("Invalid host in connection block.")
    # A short physical line stays intact on an 80-column terminal even for long DNS.
    server = ["SERVER " + host[i:i + 64] for i in range(0, len(host), 64)]
    return "\n".join(["& {", "Connect-HotStone -Setup @'", *server,
                      "PORT " + str(settings.port), "USER " + settings.user,
                      *data.splitlines(), "'@", "}"])


def prepare_session(ui, step=4):
    """Use HTTPS by default. Only an explicit O requests a local file."""
    nav = dict(allow_back=step == 4, allow_restart=step == 4)
    ui.page(step, "Set up PowerShell on your PC    /    Keep Window A open", [
        "Window A    This terminal or tab running setup on the server.",
        "Window B    Windows PowerShell on your PC.",
        "1. On your PC press Windows + R. Type the command below and press Enter.",
        "", "[PC | Run]  powershell -NoProfile", "",
        "2. Wait for the PS prompt in B. Return to A and press Enter.",
        "   In A select from & { through the final } on its own line.",
        "   Use the selection or choose Copy from the menu. Avoid Ctrl+C in A.",
        "",
        "3. In B paste once and press Enter. Wait for [OK] Text verified.",
        "   B downloads the helper from docs.libsshhs.org and checks SHA-256.",
        "   You do not need a file on your PC.",
        "4. In B type LOAD and press Enter only if you trust this setup.",
        "   Wait for [READY]. Return to A. Type READY and press Enter.",
        "",
        "Offline only: type O in A and press Enter to use a file instead.",
    ])
    offline = ui.ask("Enter to show the block", max_length=1, **nav).strip().upper() == "O"
    while True:
        if offline:
            ui.page(step, "Offline only    /    Use a file already on your PC", [
                "1. On a PC with internet access, save this file without editing it.",
                "", SESSION_URL, "",
                "   Or use the copy in client/windows in this installer archive.",
                "   Transfer it to the Windows PC and locate it in File Explorer.",
                "2. In A press Enter. Copy the entire block. In B paste and press Enter.",
                "3. When B asks for Full path, select the file in Windows Explorer.",
                "   Use Copy as path. Return to B. Paste and press Enter.",
                "   Wait for [OK] Text verified. The same SHA-256 check applies.",
                "4. In B type LOAD and press Enter. Wait for [READY].",
                "   Return to A. Type READY and press Enter.",
            ])
            ui.ask("Enter for the offline block", **nav)
        action = ("2. [B | PowerShell] Paste, Enter. Path, Enter. At [OK] type LOAD, Enter."
                  if offline else
                  "2. [B | PowerShell] Paste, Enter. At [OK] type LOAD, Enter. WAIT for [READY]")
        answer = ui.copy_panel(verifier(offline=offline), _COPY_TITLE,
            action + "\n3. [A | Setup]  After [READY] type READY or R for help. Press Enter >",
            allow_back=step == 4, answers=("READY", "R"))
        if answer == "READY":
            return
        ui.page(step, "Retry without losing your server settings", [
            "1. Keep A open. Check the last message in B.",
            "   [READY] means success. Type READY in A and press Enter.",
            "   >> means PowerShell is waiting for the end of the block.",
            "   If stuck, press Ctrl+C in B only. Wait for the PS prompt.",
            "   Download failed? Check internet access to docs.libsshhs.org on the PC.",
            "   Cannot read file? Check the path on your PC if you chose offline.",
            "   Wrong SHA-256? Stop. Verify the installer and source independently.",
            "   Load failed? Check Windows OpenSSH Client and PowerShell.",
            "   Leave your PowerShell security settings unchanged.",
            "",
            "2. In A press Enter to retry the automatic download.",
            "   For the offline file only, type O and press Enter instead.",
            "3. In A copy the entire block. In B paste once and press Enter.",
            "   Wait for [OK]. Type LOAD and press Enter. Wait for [READY].",
        ])
        reply = ui.ask("Enter to retry", max_length=5, **nav).strip().upper()
        if reply == "READY":
            return
        offline = reply == "O"


def fido_key_page(ui, mode):
    create = mode == "new-sk"
    keep = mode == "keep-sk"
    command = "New-HotStoneKey -Fido2" if create else "Use-HotStoneKey -Fido2"
    lines = [
        "1. Keep A open. Plug the USB key into your Windows PC.",
        "   In PowerShell B at PS C:\\...> type the command below and press Enter.",
        "", "[B | PowerShell]  " + command, "",
    ]
    if create:
        lines += [
            "2. In B enter the FIDO2 PIN only at the local security prompt.",
            "   Touch the USB key when it flashes. If unsure of the PIN, cancel.",
            "   At Enter passphrase, type a separate strong file passphrase in B.",
            "   Press Enter. Repeat when asked, including the final file check.",
        ]
    else:
        lines += [
            "2. In B press Enter for .ssh\\hotstone-fido2 or type the full path",
            "   without .pub and press Enter. Enter the file passphrase if asked.",
            "   In Step 7 you will use the FIDO2 PIN and touch the USB key.",
        ]
    lines += ["", "3. WAIT in B for 'Login key fingerprint'. Never paste your PIN into A."]
    if keep:
        lines += ["4. Return to Window A. Press Enter to compare fingerprints."]
    else:
        lines += [
            "   Wait for 'Public key copied to clipboard.' If copying failed,",
            "   copy the whole line starting with sk-ssh-ed25519@openssh.com.",
            "4. In A choose Paste once. Wait for **** in the hidden field. Press Enter.",
            "   Lost B? Type R in A and press Enter. To copy again run this in B.",
            "", "[B | PowerShell]  Copy-HotStonePublicKey",
        ]
    ui.page(4, "FIDO2    /    Work in PowerShell B first", lines)
    if keep:
        ui.ask("Enter to compare")
        return ""
    return ui.ask("Public sk-ssh-ed25519 line", secret=True, max_length=16384,
                  help_text="1. In B run Copy-HotStonePublicKey and press Enter.\n"
                            "2. In A paste only the public key line and press Enter.").strip()


def retry_fido_paste(ui, text):
    # Never echo the pasted value, even if a private key was copied by mistake.
    if not text:
        reason = "The field was empty. Nothing was pasted."
    elif text.startswith(("256 SHA256:", "SHA256:")):
        reason = "That was a fingerprint. Use the public key line."
    elif text.startswith("ssh-ed25519 "):
        reason = "This is a file key. The selected method requires a FIDO2 key."
    elif text.startswith("sk-ssh-ed25519@openssh.com "):
        reason = "Incomplete key or wrong application. Use the HotStone FIDO2 key."
    else:
        reason = "The input was not a complete HotStone FIDO2 public key."
    ui.page(4, "Paste the public key again    /    Keep the same USB key", [
        "[STOP] " + reason, "",
        "1. In B at the PS prompt, type this command and press Enter.",
        "", "[B | PowerShell]  Copy-HotStonePublicKey", "",
        "2. Wait for 'Public key copied to clipboard.' Leave the selection alone.",
        "   The public key starts with sk-ssh-ed25519@openssh.com.",
        "3. In A use Paste from the terminal menu once. Wait for ****.",
        "   Press Enter. Compare the entire fingerprint with B before confirming.",
        "",
        "Lost B? Type R in A and press Enter. To change method type M, then Enter.",
    ])
    return ui.ask("Public sk-ssh-ed25519 line", secret=True, max_length=16384).strip()


def key_page(ui, mode):
    if mode in ("new-sk", "existing-sk", "keep-sk"):
        return fido_key_page(ui, mode)
    create = mode == "1"
    lines = [
        "1. In B at PS C:\\...> type only the command after the label. Press Enter.",
        "",
        "[B | PowerShell]  " + ("New-HotStoneKey" if create else "Use-HotStoneKey"),
        "",
        "2. In B enter a passphrase of 12 to 128 characters and press Enter." if create else
        "2. In B press Enter for .ssh\\hotstone-server or type the full path to",
        "   Type it again and press Enter. Keep the passphrase on this PC." if create else
        "   your private key without .pub. Press Enter. Unlock it when asked.",
        "   Name in use? Type USE to reuse it, or a new file name. Press Enter." if create else
        "   If a file picker opens, close it. Enter paths only at the path prompt.",
        "",
    ]
    if mode == "3":
        lines += ["3. Wait for 'Login key fingerprint' in B. Keep your saved public key.",
                  "   Return to Window A and press Enter to compare fingerprints."]
    else:
        lines += [
            "3. WAIT in B until you see 'Public key copied to clipboard.'",
            "   If copying failed, select the whole ssh-ed25519 line in B and copy it.",
            "",
            "4. In Window A use Paste once at the public key field. Press Enter.",
            "   **** means the input is hidden. Only the ssh-ed25519 line belongs here.",
            "   Keep the private key, passphrase and SHA256 fingerprint out of this box.",
            "",
            "   Lost B? Type R in A and press Enter. To copy again, run this in B.",
            "[B | PowerShell]  Copy-HotStonePublicKey",
        ]
    ui.page(4, "Prepare your login key    /    Work in PowerShell (B) first", lines)
    if mode == "3":
        ui.ask("Enter to compare")
        return ""
    return ui.ask("Public ssh-ed25519 line", secret=True, max_length=16384,
                  help_text="1. In B run Copy-HotStonePublicKey and press Enter.\n"
                            "2. In A use Paste once and press Enter. Never paste a private key.\n"
                            "3. If B closed, type R at the empty key prompt in A and press Enter.").strip()


def fingerprint_lines(user, login):
    return [
        f"1. In PowerShell (B) find 'Login key fingerprint' for {user}.",
        "   To see it again, type the following command in B and press Enter.",
        "", "[B | PowerShell]  Get-HotStoneKeyFingerprint", "",
        "2. Compare the ENTIRE SHA256 value in B to this value in Window A.",
        login, "",
        "3. In A type 1 and press Enter only if they match exactly.",
        "   If unsure, press Enter to choose No and return to key selection.",
        "   This checks your PC key. You will verify the server key in Step 7.",
    ]


def login_page(ui, settings, pins, takeover):
    block = connection_block(settings, pins)
    while True:
        ui.page(7, "Test a new connection    /    Use the same PowerShell window", [
            "1. Keep Window A open. Find your PowerShell window (B).",
            "   Wait for PS C:\\...> in B. If B is closed, type R in A and press Enter.",
            "",
            "2. In Window A press Enter to display ONE connection block.",
            "   Select from & { through the final } on its own line.",
            "   Use Copy if needed. Avoid Ctrl+C in A. It can interrupt setup.",
            "",
            "3. Switch to B. Use Paste and press Enter once. Wait for the question.",
            "   Check the user, address, port and server fingerprint shown in A.",
            ("   If they match, type Y in B and press Enter. Unlock the local file."
             if getattr(settings, "require_fido2", False) else
             "   If they match, type Y in B and press Enter. Unlock your key if asked."),
            *(["   In B enter the FIDO2 PIN when prompted. Touch the flashing USB key."]
              if getattr(settings, "require_fido2", False) else []),
            "   A changed fingerprint means STOP. Check with the server owner.",
            "",
            "4. After the banner, B is now Linux. Finish the checks before Step 8.",
            "   Type only the command after each [B | Linux] label, then press Enter.",
        ])
        answer = ui.ask("Enter for login, R to reload", allow_back=False, allow_restart=False,
                        help_text="1. Keep A open. Use R if you need a new PowerShell window.\n"
                                  "2. Repeat the verified connection. Check the address and firewall.")
        if answer.upper() != "R":
            break
        prepare_session(ui, 7)
        ui.page(7, "Reopen your existing key", [
            "1. In the new PowerShell window (B), type this and press Enter.",
            "", "[B | PowerShell]  Use-HotStoneKey" + (" -Fido2" if getattr(settings, "require_fido2", False) else ""), "",
            "2. Choose your existing key. Wait for 'Login key fingerprint'.",
            "3. Return to Window A. Press Enter to repeat the connection test.",
        ])
        ui.ask("Enter when B shows your key", allow_back=False, allow_restart=False)
    # Keep even four SERVER lines and a 32-character account within 80 x 24.
    lines = [
        "2. [B | PowerShell]  Paste, then Enter. Compare SERVER and these details.",
        f"   Login   {settings.user}    TCP {settings.port}",
        "   Server key    " + pins["host"],
        ("3. Match? In B type Y, Enter. Unlock file. FIDO2 PIN and touch. WAIT."
         if getattr(settings, "require_fido2", False) else
         "3. If all match, type Y and press Enter. Unlock your key. WAIT for Linux."),
        "4. At the Linux $ prompt in B, run each command. Press Enter after each.",
        "[B | Linux]  id -un",
    ]
    if takeover:
        lines.append("[B | Linux]  sudo -l")
    lines += ["[B | Linux]  exit",
              "5. WAIT for [OK] and PS C:\\...> in B. On [RETRY] follow the steps in B.",
              "6. [A | Setup]  Press Enter to report success or get help."]
    spare = 24 - (2 + len(block.splitlines()) + len(lines))
    if spare >= 1:
        lines.insert(5, "")
    if spare >= 2:
        lines.insert(-2, "")
    if spare >= 3:
        lines.insert(0, "")
    ui.copy_panel(block, _COPY_TITLE,
                  "\n".join(lines), allow_back=False)
