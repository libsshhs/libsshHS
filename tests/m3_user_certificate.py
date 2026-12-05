"""P48: exercise the installed server ABI with OpenSSH user certificates on loopback."""

import argparse
import shutil
import socket
import subprocess as sp
import sys
import tempfile
from pathlib import Path

from m3_host_identity import DRIVER, listening


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--driver", type=Path, default=DRIVER)
    parser.add_argument("--library", type=Path)
    parser.add_argument("--revocation", action="store_true", help="include the 0.7.0 P49 cases")
    parser.add_argument("--selectors", action="store_true", help="include rc.3 key and CA/serial revocation")
    parser.add_argument("--services", action="store_true", help="include the 0.8.0 P50 cases")
    parser.add_argument("--parallel-exec", action="store_true", help="exercise the same account policy with P53 channels")
    opt = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="hotstone-p48-") as tmp:
        work = Path(tmp)
        for key in ("ca", "foreign", "host", "user", "other"):
            sp.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key],
                   cwd=work, check=True, timeout=15)
        shutil.copyfile(work / "user.pub", work / "public-only.pub")
        host = (work / "host.pub").read_text().split()[:2]
        (work / "known_hosts").write_text("p48.test " + " ".join(host) + "\n")
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = str(reserve.getsockname()[1])
        driver = [sys.executable, str(opt.driver.resolve()), "--port", port, "--host-key", "host"]
        if opt.parallel_exec:
            driver += ["--parallel-exec"]
        if opt.library:
            driver += ["--library", str(opt.library.resolve())]
        cert_algorithm = "ssh-ed25519-cert-v01@openssh.com"

        def issue(*, ca="ca", principals="hotstone,second", interval="-1m:+1h", options=(), subject="user"):
            args = ["ssh-keygen", "-q", "-s", ca, "-I", "P48", "-V", interval]
            if principals:
                args += ["-n", principals]
            sp.run([*args, *options, subject + ".pub"], cwd=work, timeout=10, check=True)
            (work / (subject + "-cert.pub")).replace(work / "issued.pub")

        def connect(case, *, accept=False, account="hotstone", identity="user", cert=True,
                    expect_probe=False, cert_only=False, host_cert=False, certificate="issued.pub",
                    request=("hotstone-test",), ssh_options=(), channel_error=None, suite=None):
            algorithms = cert_algorithm if cert_only else cert_algorithm + ",ssh-ed25519"
            cmd = ["ssh", "-F", "none", "-vv", "-nT", "-p", port, "-i", identity,
                   "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
                   "-o", "StrictHostKeyChecking=yes", "-o", "HostKeyAlias=p48.test",
                   "-o", "UserKnownHostsFile=known_hosts", "-o", "GlobalKnownHostsFile=none",
                   "-o", "PreferredAuthentications=publickey", "-o", "UpdateHostKeys=no",
                   "-o", "CertificateFile=" + (certificate if cert else "none"),
                   "-o", "PubkeyAcceptedAlgorithms=" + (algorithms if cert else "ssh-ed25519"),
                   *ssh_options, account + "@127.0.0.1", *request]
            result = sp.run(cmd, check=False, cwd=work, capture_output=True, timeout=12)
            lines = result.stderr.splitlines()
            if cert:
                offered = any(b"Offering public key:" in line and b"ED25519-CERT" in line
                              for line in lines)
                assert offered or (host_cert and b"not a user certificate" in result.stderr), result.stderr
                cert_accepted = any(b"Server accepts key:" in line and b"ED25519-CERT" in line
                                    for line in lines)
                assert cert_accepted == (accept or expect_probe or channel_error is not None), result.stderr
            if accept:
                assert result.returncode == 0 and result.stdout.strip() == b"HotStone SSH test OK", result
            else:
                assert result.returncode == 255 and not result.stdout, result
                assert (channel_error or b"Permission denied (publickey)") in result.stderr, result.stderr
            suite = suite or ("P48" if certificate == "issued.pub" else "P49")
            print(f"{suite} {case}: SSH exit {result.returncode}", flush=True)

        with listening([*driver, "--user-ca", "ca.pub"], work) as (server, _):
            issue()
            connect("second account listed on same certificate", account="second", expect_probe=True)
            connect("accepted public certificate without private key",
                    identity="public-only.pub", expect_probe=True)
            connect("different private identity", identity="other", expect_probe=True)
            connect("ordinary key in CA-only mode", cert=False)
            issue(principals="HOTSTONE")
            connect("case-sensitive account")
            issue(principals="")
            connect("empty principals")
            issue(ca="foreign")
            connect("untrusted CA")
            issue(options=["-h"])
            connect("host certificate used for login", host_cert=True)
            issue(interval="-2h:-1h")
            connect("expired certificate")
            issue(interval="+1h:+2h")
            connect("future certificate")
            issue(options=["-O", "critical:p48-test"])
            connect("unsupported critical option")
            issue()
            connect("authorized account with matching private key", accept=True)
            assert server.wait(timeout=5) == 0
        with listening([*driver, "--public-key", "user.pub"], work) as (server, _):
            connect("certificate in pinned-key mode", cert_only=True)
            connect("legacy pinned key", cert=False, accept=True)
            assert server.wait(timeout=5) == 0

        if opt.revocation:
            ca_mode = [*driver, "--user-ca", "ca.pub"]
            for name in ("first.pub", "second.pub", "third.pub"):
                issue()
                (work / "issued.pub").replace(work / name)
                with listening(ca_mode, work) as (server, _):
                    connect("before revocation " + name, accept=True, certificate=name)
                    assert server.wait(timeout=5) == 0
            with listening([*ca_mode, "--revoke-certificate", "third.pub",
                            "--revoke-certificate", "first.pub", "--revoke-certificate", "first.pub"], work) as (server, _):
                connect("refused before public-key probe confirmation", certificate="first.pub")
                connect("second entry also revoked", certificate="third.pub")
                connect("same CA, key and serial still accepted", accept=True, certificate="second.pub")
                assert server.wait(timeout=5) == 0
            issue(ca="foreign")
            for bad in ("missing.pub", "public-only.pub", "issued.pub"):
                result = sp.run([*ca_mode, "--revoke-certificate", bad], check=False, cwd=work, capture_output=True, timeout=5)
                assert result.returncode != 0 and b"Listening on" not in result.stdout and bad.encode() in result.stderr, result
                print(f"P49 rejected revocation input {bad} before listening", flush=True)

        if opt.selectors:
            issue(options=["-z", "17"])
            (work / "issued.pub").replace(work / "blocked.pub")
            ca_mode = [*driver, "--user-ca", "ca.pub"]
            with listening([*ca_mode, "--revoke-key-certificate", "blocked.pub"], work) as (server, _):
                issue(options=["-z", "18"])
                connect("reissued certificate for revoked subject", suite="N4")
                issue(options=["-z", "18"], subject="other")
                connect("different subject authorized", identity="other", accept=True, suite="N4")
                assert server.wait(timeout=5) == 0
            with listening([*ca_mode, "--revoke-serial-certificate", "blocked.pub"], work) as (server, _):
                issue(options=["-z", "17"], subject="other")
                connect("revoked issuer/serial with different subject", identity="other", suite="N4")
                issue(options=["-z", "19"])
                connect("same subject with fresh serial authorized", accept=True, suite="N4")
                assert server.wait(timeout=5) == 0

        if opt.services:
            ca_mode = [*driver, "--user-ca", "ca.pub"]
            generous = [*ca_mode, "--account-permit-port-forwarding"]
            forced = ["-O", "clear", "-O", "force-command=hotstone-test"]
            tcp = ("-W", "127.0.0.1:1")
            denied = b"TCP forwarding denied by policy"
            unavailable = b"TCP forwarding service unavailable"

            with listening(generous, work) as (server, _):
                issue(options=["-O", "force-command=other-command"])
                connect("forced command outside account allowance", suite="P50")
                issue(options=[*forced, "-O", "critical:unknown-p50"])
                connect("unknown critical option alongside force-command", suite="P50")
                issue(options=["-O", "clear"])
                connect("without force-command an unrelated exec is refused", request=("other-command",),
                        channel_error=b"exec request failed", suite="P50")
                issue(options=forced)
                connect("account permits forwarding, certificate omits it", request=(), ssh_options=tcp,
                        channel_error=denied, suite="P50")
                connect("requested other-command, handler ran hotstone-test", request=("other-command",),
                        accept=True, suite="P50")
                assert server.wait(timeout=5) == 0
            issue(options=[*forced, "-O", "permit-port-forwarding"])
            for mode, error, case in ((ca_mode, denied, "account denies forwarding, certificate permits it"),
                                      (generous, unavailable, "both permit forwarding, exec profile has no TCP relay")):
                with listening(mode, work):
                    connect(case, request=(), ssh_options=tcp, channel_error=error, suite="P50")
            for request, options, case in (((), (), "shell request runs only the forced handler"),
                                           (("sftp",), ("-s",), "subsystem request runs only the forced handler")):
                with listening(ca_mode, work) as (server, _):
                    connect(case, request=request, ssh_options=options, accept=True, suite="P50")
                    assert server.wait(timeout=5) == 0
            shutil.copyfile(work / "issued.pub", work / "revoked-forced.pub")
            with listening([*generous, "--revoke-certificate", "revoked-forced.pub"], work):
                connect("revoked forced-command certificate", suite="P50")


if __name__ == "__main__":
    main()
