"""Read-only final screens. Only the two authenticated remote invocations can switch access."""
from datetime import datetime, timedelta, timezone
import ipaddress
import subprocess

from setup_i18n import tr
from setup_guidance import connection_script, remote_host
from setup_system import ctl
import setup_switch
import setup_windows


def unit_rows():
    """Never infer 'disabled' from an unreadable or missing unit."""
    rows = []
    for name in (setup_switch.SERVICE, "ssh.service", "ssh.socket", setup_switch.RESTORE, setup_switch.TIMER):
        state = {}
        try:
            raw = ctl("show", "--no-pager", "-p", "ActiveState,UnitFileState", name, check=False)
            state = dict(line.split("=", 1) for line in raw.splitlines() if "=" in line)
        except (OSError, RuntimeError, subprocess.SubprocessError):
            pass
        rows.append(f"{name:<41} {state.get('ActiveState') or '?':<13} {state.get('UnitFileState') or '?'}")
    return rows


def switch_state():
    """Sample the durable journal, which has priority over any earlier outcome."""
    try:
        if setup_switch.PENDING.exists():
            state = setup_switch.read_pending(setup_switch.PENDING)
            now = setup_switch.stamp()
            elapsed = now["usec"] - state["usec"]
            if now["boot"] != state["boot"] or elapsed < 0 or elapsed >= 300_000_000:
                return "recovering", ""
            if setup_switch.REQUEST.exists():
                return "starting", ""
            left = (300_000_000 - elapsed + 999_999) // 1_000_000
            deadline = datetime.now(timezone.utc) + timedelta(microseconds=300_000_000 - elapsed)
            return "pending", f"{left // 60:02}:{left % 60:02}    /    {deadline:%H:%M:%S UTC}"
        if setup_switch.REQUEST.exists():
            return "prepared", ""
        if setup_switch.RESULT.exists():
            outcome = setup_switch.read_pending(setup_switch.RESULT)["outcome"]
            if outcome in ("confirmed", "restored"):
                return outcome, ""
    except (OSError, KeyError, TypeError, ValueError, RuntimeError, OverflowError):
        return "pending" if setup_switch.PENDING.exists() else "unknown", ""
    return "unknown", ""


def pc_login(ui, settings, pins, takeover):
    windows = settings.terminal == "windows"
    while True:
        if windows:
            setup_windows.login_page(ui, settings, pins, takeover)
        else:
            ui.page(7, "Test a login from Window B", [
                "1. Keep Window A open. Check the server fingerprint below.",
                pins["host"],
                "2. Press Enter. In the viewer, press P and select the whole block.",
                "3. In your local terminal (Window B), paste the block and press Enter.",
                "   Enter the path to your private key when asked. Stop on a mismatch.",
                "4. In A press Enter to leave the copy view, then Enter to continue.",
            ])
            ui.ask("Enter to show the command", allow_back=False, allow_restart=False)
            ui.log_view(connection_script(settings, "", pins["client"], pins["host_public"]),
                        "Window A    Press P to show the block for copying", syntax=True)
        actions = ["1. In Window B, at the new Linux prompt, press Enter after each line.",
                   "", "[B | Linux]  id -un", f"   Expected account    {settings.user}"]
        if takeover:
            actions += ["", "[B | Linux]  sudo -l",
                        "   Enter your Linux password if asked. F3 explains the permissions."]
        actions += ["", "[B | Linux]  exit", "",
                    "2. Wait for the local prompt in B. In Window A select your result."]
        if windows:
            actions = [
                "1. Check Window B. Are you still at the Linux prompt ending in $?",
                "   Only in that case, finish the checks and run this before Step 8.",
                "", "[B | Linux]  exit", "",
                "2. Wait for [OK] and PS C:\\...> in B. Keep that PowerShell window open.",
                "   If [RETRY] appears, follow the instructions in B before continuing.",
                f"   Did id -un show exactly {settings.user}?",
                "   Did sudo -l allow both actions? Press F3 to check." if takeover else
                "   This checks access from your own computer.",
                "3. Back in A choose 1 only after success. Choose 2 if unsure.",
            ]
        ui.page(7, "Check the account in Window B", actions)
        choice = ui.choose([
            ("1", f"I saw {settings.user}" + (" and verified sudo permissions" if takeover else "")),
            ("2", "Retry or get help with the login"),
            ("3", "Finish without switching OpenSSH")], default="2", allow_back=False, allow_restart=False,
            help_text=("1. In Window B, look for (ALL : ALL) ALL or permission to run both commands.\n"
                       "sudo hotstone-login-setup --switch-openssh\nsudo hotstone-login-setup --confirm\n"
                       "2. If unsure, keep your original login open. Choose 3 in Window A."))
        if choice != "2":
            return choice == "1"
        ui.page(7, "Troubleshoot the PC login", [
            "1. Keep Window A open. Choose the problem shown in Window B.",
            "2. Press Enter for help. Setup cannot see your PC screen."])
        reason = ui.choose([("1", "The host key changed"), ("2", "Permission denied (publickey)"),
                            ("3", "The connection closed or timed out"), ("4", "Wrong account or sudo failed"),
                            ("5", "Retry with the verified login details")],
                           default="5", allow_back=False, allow_restart=False)
        help_lines = {
            "1": ["[STOP] The server presented a different host key.",
                  "1. Stop in Window B. Never remove the saved key to silence a warning.",
                  f"2. Verify {remote_host(settings)} TCP {settings.port} through the provider console.",
                  pins["host"], "3. Retry only after independently verifying this exact fingerprint."],
            "2": ["1. Check the private key in Window B. Never transfer it to Window A.",
                  "[B | PowerShell]  Use-HotStoneKey" + (" -Fido2" if getattr(settings, "require_fido2", False) else "") if windows else "[B | Terminal]  ssh-keygen -l -E sha256 -f ~/.ssh/hotstone-server.pub",
                  "2. Press Enter and compare the login fingerprint.", pins["client"]],
            "3": [f"1. Check access from your PC to {remote_host(settings)}, TCP {settings.port}.",
                  "2. Check the firewall and router. Keep Window A open."],
            "4": [f"1. Expect {settings.user} from id -un in Window B.",
                  "2. Keep the existing SSH service available until permissions are clear."],
        }
        if reason in help_lines:
            ui.log_view("\n".join(help_lines[reason]), "Window B    Login help")


def _windows_handover(endpoint, fingerprint, clock="", *, fido2=False):
    """B has two prompts. Display one action and only for the current server state."""
    confirm = bool(clock)
    lines = (["OpenSSH paused.    TIME LEFT    " + clock,
              "1. Keep A open. Confirm from a NEW connection before the timer expires."]
             if confirm else
             ["1. Keep A open and have the provider console ready. No timer is running.",
              "   The switch stops OpenSSH network access for other users and jobs."])
    lines += [
        "",
        "2. Switch to B. If you still see user@server:~$ type exit and press Enter.",
        "   WAIT for PS C:\\...> on your PC. Type only the command after the label.",
        "",
        "[B | PowerShell]  Connect-HotStone " + ("-Confirm" if confirm else "-Switch"),
        "",
        "3. Press Enter. Compare the user, address, port and server fingerprint.",
        endpoint, "   " + fingerprint,
        "   If all match, answer both prompts in B. Press Enter after each answer.",
        "[B | PowerShell]  Y",
        "[B | PowerShell]  " + ("CONFIRM" if confirm else "SWITCH"),
        ("   Unlock the file. Enter the FIDO2 PIN and touch. Use Linux password for sudo."
         if fido2 else "   Unlock the key. If sudo asks, type your Linux password and press Enter."),
    ]
    if confirm:
        lines += ["4. Wait for 'New HotStone connection confirmed' in B. Return to A.",
                  "   A updates automatically. Expiry or reboot restores earlier access."]
    else:
        lines += ["4. Wait for PS C:\\...> in B. Return to A. Press Enter to see the timer.",
                  "   You have five minutes after OpenSSH stops to confirm in a new login."]
    return lines


def handover(ui, settings, pins):
    windows = settings.terminal == "windows"
    fido2 = getattr(settings, "require_fido2", False)
    endpoint = f"   {settings.user}@{remote_host(settings) or settings.address}   TCP {settings.port}"
    recovery = (
        "1. In Window B, start another verified HotStone login.\n" +
        ("\n[B | PowerShell]  Connect-HotStone -Retry\n\n" if windows else "Use the same pinned login block from Step 7.\n") +
        "2. At the Linux prompt, run this command and press Enter.\n"
        "\n[B | Linux]  sudo hotstone-login-setup --rollback-openssh\n\n"
        "3. In Window A, refresh the status. Test the original login again.\n"
        "4. If unreachable, use your server console or wait for recovery.")
    while True:
        state, clock = switch_state()
        if state == "prepared":
            ui.page(8, "Start the protected OpenSSH switch",
                    _windows_handover(endpoint, pins["host"], fido2=fido2) if windows else [
                "1. Keep A open and have the provider console ready. No timer is running.",
                "   This affects other OpenSSH users, jobs and tunnels.",
                "2. In B return to the local terminal. In A press Enter, then P.",
                "   Copy the entire block. Paste it into B and press Enter.",
                "", "   The block runs sudo hotstone-login-setup --switch-openssh", "",
                "3. Verify the destination and key. Unlock the key if asked.",
                endpoint, pins["host"],
                "   Enter the Linux password if sudo asks. Press Enter.",
                "   Confirm from a new login within five minutes after OpenSSH stops.",
                "4. Wait for the local prompt in B. Return to A and press Enter."])
            if ui.ask("Enter to check, Q to leave", allow_back=False, allow_restart=False, help_text=recovery).upper() == "Q":
                return
            if not windows and switch_state()[0] == "prepared":
                ui.log_view(connection_script(settings, "switch-openssh", pins["client"], pins["host_public"]),
                            "Window B    Start the switch", syntax=True)
                ui.ask("Enter to check after the command", allow_back=False, allow_restart=False, help_text=recovery)
        elif state in ("starting", "recovering") or state == "pending" and not clock:
            ui.page(8, "Check OpenSSH recovery", [
                "[WAITING] The handover is changing or the deadline cannot be verified.",
                "1. Keep Window A open. Check the status again. F3 shows recovery steps.",
                "2. Do not confirm an expired or unverified handover."])
            if state != "pending" and getattr(ui, "_screen", False):
                ui.wait_status(recovery)
            elif ui.ask("Enter to refresh, Q to leave", allow_back=False, allow_restart=False, help_text=recovery).upper() == "Q":
                return
        elif state == "pending":
            ui.page(8, "Confirm from a second fresh login",
                    _windows_handover(endpoint, pins["host"], clock, fido2=fido2) if windows else [
                "OpenSSH network access is paused.", "TIME LEFT    " + clock,
                "1. Keep A open. Return to the local terminal in B.",
                "2. In A press Enter, then P. Copy the full block for a NEW login.",
                "", "   The block runs sudo hotstone-login-setup --confirm", "",
                "   Paste into B and press Enter. Check the target. Unlock the key.",
                endpoint, pins["host"],
                "   If sudo asks, enter your Linux password and press Enter.",
                "3. Wait for 'New HotStone connection confirmed' in B. Return to A.",
                "   Press Enter to refresh A. F3 shows recovery steps.",
                "   Timeout or a reboot before confirmation restores the previous access."])
            if windows:
                ui.wait_status(recovery)
            else:
                ui.ask("Enter to show the command", allow_back=False, allow_restart=False, help_text=recovery)
                if switch_state()[0] == "pending":
                    ui.log_view(connection_script(settings, "confirm", pins["client"], pins["host_public"]),
                                "Window B    Confirm the switch", syntax=True)
                    ui.ask("Enter to refresh", allow_back=False, allow_restart=False, help_text=recovery)
        else:
            if state == "restored":
                ui.page(8, "Previous OpenSSH settings restored", [
                    "[RESTORED] The previous attempt has ended. Do not confirm it.",
                    *unit_rows(), "",
                    "1. Open a new SSH session. Test the original account and port.",
                    "2. Keep a working session open. Review the log before another switch."])
                ui.ask("Enter for the summary", allow_back=False, allow_restart=False, help_text=recovery)
            return


def summary(ui, result, execution, config):
    settings, pins, takeover = result["settings"], result["pins"], result["takeover"]
    remote = not ipaddress.ip_address(settings.address).is_loopback
    tested = False
    retry = remote
    state = "preserved"
    while True:
        if retry:
            tested = pc_login(ui, settings, pins, takeover)
            retry = False
            if tested and takeover:
                handover(ui, settings, pins)
        if takeover:
            state, _ = switch_state()
        outcome = {
            "pending": "confirmation is pending. Check the recovery timer.",
            "starting": "switch starting. Check the recovery timer.",
            "recovering": "recovery due. Check both SSH services.",
            "confirmed": "switch confirmed from a fresh connection.",
            "restored": "previous settings restored.",
            "prepared": "switch prepared, not yet performed.",
            "preserved": "existing settings preserved.",
        }.get(state, "check the actual service states below.")
        target = f"{settings.user}@{remote_host(settings) or settings.address}   TCP {settings.port}"
        login = "confirmed by you" if tested else "not yet confirmed" if remote else "local tests only"
        lines = ["Local login test: passed.    PC login: " + login, "OpenSSH: " + outcome,
                 "Server    " + target, "Host key  " + pins["host"],
                 "UNIT                                      NOW           AT BOOT", *unit_rows(),
                 "Configuration    " + str(config), "Test log    " + str(execution.log_path)]
        if not tested and remote:
            lines.append("Keep Window A open until you have a working remote login.")
        if state in ("pending", "recovering", "starting"):
            lines.append("Recovery is still pending. F3 shows how to restore access.")
        if tested:
            lines.append("In Window A select an action and press Enter. Keep a working login open.")
        ui.page(9, "Review the server state" if tested else "Check your access before leaving", lines)
        options = [("1", "Finish and leave a summary in the server shell"),
                   ("2", "Show how to reconnect and verify startup"), ("3", "View the test log")]
        if not tested and remote:
            options.insert(0, ("4", "Retry the PC login"))
        help_text = ("1. Use a fresh server connection or your provider console.\n"
                     "2. For immediate recovery press Enter after this command.\n"
                     "sudo hotstone-login-setup --rollback-openssh\n"
                     "3. Active means running now. Enabled means configured to start at boot.")
        action = ui.choose(options, default="4" if not tested and remote else "1", allow_back=False,
                           allow_restart=False, enter_label=tr("Ausführen", "Select"), help_text=help_text)
        if action == "1":
            return lines[:4] + ["Configuration    " + str(config)] + (["Keep a working server connection open."] if not tested else [])
        if action == "4":
            retry = True
        elif action == "3":
            ui.log_view(execution.text(), tr("Prüfprotokoll", "Test log"))
        else:
            lines = ["1. Use a verified connection. Press Enter after each command."]
            if remote and settings.terminal == "windows":
                lines += ["   In B wait for PS C:\\...> on your PC. If B closed, repeat Steps 4 and 7.",
                          "", "[B | PowerShell]  Connect-HotStone -Retry" if tested else
                          "   Use Retry on the summary screen to test the PC login.", ""]
            elif not remote:
                lines += ["   This listener is local only. Use the server console."]
            shell = "[B | Linux]  " if remote else "[Server]  "
            lines += [f"2. At the Linux prompt expect {settings.user} from the first command.", "",
                      shell + "id -un", shell + "systemctl is-active hotstone-login.service ssh.service ssh.socket",
                      shell + "systemctl is-enabled hotstone-login.service ssh.service ssh.socket", "",
                      "3. Repeat after your next planned reboot. Setup will not reboot now.",
                      "   To edit saved settings later, run this at the Linux prompt.", "",
                      shell + "sudo hotstone-login-setup"]
            ui.page(9, "Reconnect and verify startup", lines)
            ui.ask("Enter to return", allow_back=False, allow_restart=False, help_text=help_text)
