"""Run a private OpenSSH reference process on stdio for one connection."""

import getpass
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


def main():
    daemon, fixture, key, kex = sys.argv[1:5]
    cipher = sys.argv[5] if len(sys.argv) > 5 else None
    command = """ForceCommand test "$SSH_ORIGINAL_COMMAND" = hotstone-m1 || exit 67; printf 'M1-OUT\\n'; printf 'M1-ERR\\n' >&2; exit 23"""
    if len(sys.argv) > 6 and sys.argv[6] == "bulk":
        command = """ForceCommand test "$SSH_ORIGINAL_COMMAND" = hotstone-m1 || exit 67; python3 -c 'import sys,time; sys.stdout.buffer.write(b"X"*24576); sys.stdout.flush(); time.sleep(0.2); sys.stdout.buffer.write(b"X"*24576)'; printf 'M1-ERR\\n' >&2; exit 23"""
    # OpenSSH's StrictModes checks every parent up to the account's home.
    with tempfile.TemporaryDirectory(prefix=".hotstone-sshd-", dir=Path.home()) as temp:
        base = Path(temp)
        for src, dst in [("host", "host"), (key + ".pub", "authorized_keys")]:
            shutil.copyfile(Path(fixture) / src, base / dst)
            (base / dst).chmod(0o600)
        cfg = base / "sshd_config"
        cfg.write_text(
            "\n".join(
                [
                    "HostKey " + str(base / "host"),
                    "AuthorizedKeysFile " + str(base / "authorized_keys"),
                    "AllowUsers " + getpass.getuser(),
                    "AuthenticationMethods publickey",
                    "PasswordAuthentication no",
                    "KbdInteractiveAuthentication no",
                    "PermitTTY no",
                    "PermitUserRC no",
                    "DisableForwarding yes",
                    *(["RekeyLimit 1K"] if "peer-rekey" in sys.argv[7:] else []),
                    "PermitRootLogin no",
                    "HostKeyAlgorithms ssh-ed25519",
                    "PubkeyAcceptedAlgorithms ssh-ed25519",
                    *([] if kex == "default" else ["KexAlgorithms " + kex]),
                    *([] if cipher in (None, "default") else ["Ciphers " + cipher]),
                    "PrintMotd no",
                    "LogLevel DEBUG2",
                    command,
                ]
            )
            + "\n"
        )
        return subprocess.run(
            [daemon, "-i", "-e", "-f", str(cfg)], timeout=25, check=False
        ).returncode


if __name__ == "__main__":
    sys.exit(main())
