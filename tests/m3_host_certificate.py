"""P47 interoperability with a private stdio-only OpenSSH server. Run on Linux or WSL."""

import argparse
import base64
import getpass
import hashlib
import os
import shutil
import subprocess as sp
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "werkzeuge"))
from m1_test import generate, process


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--windows", action="store_true", help="run the native Windows client from WSL")
    parser.add_argument("--client", type=Path, help="path to the packaged C client example")
    parser.add_argument("--sshd", default="/usr/sbin/sshd")
    parser.add_argument("--revocation", action="store_true", help="include the 0.7.0 P49 cases")
    opt = parser.parse_args()
    platform = "windows-x64" if opt.windows else "linux-x64"
    sdk = ROOT / "Client Bibiliothek/paket/m3" / ("0.7.0" if opt.revocation else "0.5.0") / platform
    client = (opt.client or sdk / ("bin/client.exe" if opt.windows else "beispiel/client")).resolve(strict=True)
    user = getpass.getuser()
    parent = ROOT / "build/m3" if opt.windows else None
    with (tempfile.TemporaryDirectory(prefix=".p47-sshd-", dir=Path.home()) as private,
          tempfile.TemporaryDirectory(prefix="p47-client-", dir=parent) as local):
        private, local = Path(private), Path(local)
        for key in ("host", "ca", "other-ca", "user"):
            generate(private, key, "ssh-keygen")
        for filename in ("user.seed", "user.pub.raw", "host.pub.raw"):
            shutil.copyfile(private / filename, local / filename)
        cert_type = "ssh-ed25519-cert-v01@openssh.com"

        def issue(authority="ca", principals="p47.test", validity="-5m:+1h", options=()):
            cmd = ["ssh-keygen", "-q", "-s", authority, "-h", "-I", "P47", "-V", validity]
            if principals:
                cmd.extend(["-n", principals])
            sp.run([*cmd, *options, "host.pub"], cwd=private, timeout=10, check=True)

        def run(case, *, authority="ca", principals="p47.test", validity="-5m:+1h",
                options=(), expected=0, deny=False, plain=False, rekey=False, legacy=False,
                saved=None, revoked=False):
            if saved:
                shutil.copyfile(private / saved, private / "host-cert.pub")
            else:
                issue(authority, principals, validity, options)
            shutil.copyfile(private / "ca.pub.raw", local / "ca.pub.raw")
            service = "head -c 24576 /dev/zero; sleep 0.2; head -c 24576 /dev/zero" if rekey else "printf P47-ok"
            cfg = private / "sshd_config"
            cfg.write_text("\n".join([
                f"HostKey {private}/host", f"HostCertificate {private}/host-cert.pub",
                "HostKeyAlgorithms " + ("ssh-ed25519" if plain else cert_type),
                f"AuthorizedKeysFile {private}/user.pub", "AuthenticationMethods publickey",
                f"AllowUsers {user}", "PermitRootLogin no", "DisableForwarding yes",
                "PermitUserRC no", "PermitTTY no", "PasswordAuthentication no",
                "KbdInteractiveAuthentication no", "PubkeyAcceptedAlgorithms ssh-ed25519",
                "RekeyLimit " + ("4K" if rekey else "default"), "ForceCommand " + service,
            ]) + "\n")
            env = {k: v for k, v in os.environ.items() if not k.startswith("HS_")}
            env["HS_M2"] = "1"
            if not legacy:
                env["HS_CERT_HOST"] = "p47.test"
            if deny:
                env["HS_DENY_CERT"] = "1"
            if revoked:
                env["HS_REVOKED_DIGEST"] = "revoked.sha256"
            if opt.windows:
                flags = [k for k in env if k.startswith("HS_")]
                env["WSLENV"] = ":".join([*flags, env.get("WSLENV", "")])
            for name in ("remote.stdout", "client.trace"):
                (local / name).unlink(missing_ok=True)
            with (private / "daemon.log").open("wb") as log, process(
                [opt.sshd, "-i", "-e", "-f", cfg], stdin=sp.PIPE, stdout=sp.PIPE, stderr=log
            ) as peer:
                with process([client, user, "p47", "stdio", "host.pub.raw" if legacy else "unknown"],
                             cwd=local, env=env, stdin=peer.stdout, stdout=peer.stdin) as hotstone:
                    peer.stdout.close()
                    peer.stdin.close()
                    code = hotstone.wait(timeout=20)
                peer.wait(timeout=10)
            trace = (local / "client.trace").read_text().splitlines()
            output = local / "remote.stdout"
            if expected == 0:
                assert code == 0 and trace[-1] == "RESULT 0 0", (case, trace)
                assert output.read_bytes() == (bytes(49152) if rekey else b"P47-ok")
                if legacy:
                    assert "TRUST" in trace and "HOST_CERTIFICATE" not in trace
                else:
                    assert trace.index("HOST_CERTIFICATE") < trace.index("SIGN")
                    # A rekey repeats the checks, but the application approves once.
                    assert trace.count("HOST_CERTIFICATE") == 1, trace
            else:
                assert code == 125 and trace[-1] == f"RESULT {expected} 0", (case, trace)
                assert not output.exists() and "SIGN" not in trace and "TRUST" not in trace
                assert ("HOST_CERTIFICATE" in trace) == deny, (case, trace)
            print(f"{'P49' if saved else 'P47'} {platform} {case}: {trace[-1]}", flush=True)

        run("trusted host", principals="other.test,P47.TEST")
        run("host rekey", rekey=True)
        run("different CA", authority="other-ca", expected=-15)
        run("different hostname", principals="other.test", expected=-15)
        run("expired", validity="-2h:-1h", expected=-15)
        run("future", validity="+1h:+2h", expected=-15)
        run("no principals", principals="", expected=-15)
        run("critical option", options=["-O", "critical:test-option"], expected=-15)
        run("application rejects certificate", deny=True, expected=-15)
        run("plain-only peer", plain=True, expected=-4)
        run("legacy pinned key", plain=True, legacy=True)
        if opt.revocation:
            for name in ("first.pub", "second.pub"):
                issue()
                (private / "host-cert.pub").replace(private / name)
                run("before revocation " + name, saved=name)
            encoded = (private / "first.pub").read_bytes().split()[1]
            (local / "revoked.sha256").write_bytes(hashlib.sha256(base64.b64decode(encoded)).digest())
            run("revoked host certificate", saved="first.pub", revoked=True, expected=-15)
            run("sibling host certificate through rekey", saved="second.pub", revoked=True, rekey=True)


if __name__ == "__main__":
    main()
