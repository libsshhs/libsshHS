"""Export the fixed public text and a local, read-only view of the Windows screens."""
from argparse import ArgumentParser
import base64
import hashlib
from pathlib import Path
import sys
from types import SimpleNamespace

SOURCE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SOURCE / "src" / "hotstone-login"))
import setup_windows as windows


class Preview:
    """Capture real page copy. No installation, interaction, connection or file access."""

    def __init__(self):
        self.screens = []

    def page(self, step, title, lines):
        self.screens.append([f"Step {step}/9    {title}", "-" * 76, *lines])

    def ask(self, prompt, default="", **_):
        self.screens[-1].extend(["", "[A | Setup]  " + prompt + (f" [{default}]" if default else "")])
        return default

    def copy_panel(self, text, title, prompt, **_):
        self.screens.append([title, "", *text.splitlines(), prompt])
        return "READY"


def preview():
    import setup_guidance
    import setup_finish
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    def example(seed):
        public = Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32).public_key()
        line = public.public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
        key = setup_guidance.canonical_host_key(line.decode("ascii"))
        digest = hashlib.sha256(base64.b64decode(key.split()[1])).digest()
        return key, "SHA256:" + base64.b64encode(digest).decode().rstrip("=")

    ui = Preview()
    windows.prepare_session(ui)
    windows.key_page(ui, "1")
    windows.key_page(ui, "2")
    windows.key_page(ui, "3")
    windows.key_page(ui, "new-sk")
    windows.key_page(ui, "existing-sk")
    windows.key_page(ui, "keep-sk")
    host, host_pin = example(7)
    settings = SimpleNamespace(user="thomo", destination="192.0.2.42", port=2223)
    pins = {"host": host_pin, "host_public": host, "client": example(5)[1]}
    ui.page(4, "Verify the key", windows.fingerprint_lines(settings.user, pins["client"]))
    windows.login_page(ui, settings, pins, True)
    from login_keys import SecurityKey, fingerprint
    settings.require_fido2 = True
    pins["client"] = fingerprint(SecurityKey(bytes(range(32))))
    ui.page(4, "Verify the FIDO2 key", windows.fingerprint_lines(settings.user, pins["client"]))
    windows.login_page(ui, settings, pins, True)
    endpoint = "   thomo@192.0.2.42   TCP 2223"
    ui.page(8, "Start the protected OpenSSH switch", setup_finish._windows_handover(endpoint, host_pin, fido2=True))
    ui.ask("Enter to check, Q to leave")
    ui.page(8, "Confirm from a second fresh login", setup_finish._windows_handover(endpoint, host_pin, "04:59", fido2=True))
    ui.ask("Enter to refresh")
    return "HOTSTONE   /   WINDOWS   /   LOCAL SCREEN PREVIEW\n" + (
        "Example data for review only. The address and both keys are fictitious.\n"
        "The key screens show alternatives. Choose one during setup.\n"
        "For installation, use only the verifier from a trusted server session.\n\n"
        + "\n\n\n".join("\n".join(lines) for lines in ui.screens) + "\n")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Check existing files without updating them.")
    args = parser.parse_args()
    output = SOURCE.parent / "Windows"
    files = {windows.SESSION_FILE: windows.session_source(), "Terminal-preview.txt": preview()}
    if not args.check:
        output.mkdir(exist_ok=True)
    for name, value in files.items():
        path = output / name
        data = value.encode("ascii")
        if not args.check:
            path.write_bytes(data)
        if path.read_bytes() != data:
            raise SystemExit("Local preview is out of date. Regenerate " + name)
        print(name, len(data), hashlib.sha256(data).hexdigest())


if __name__ == "__main__":
    main()
