"""P67. Compare the archived M1 libraries with beta.2 using the same classical SSH profile."""
import argparse
import getpass
import hashlib
import json
import math
import shlex
import shutil
import statistics
import subprocess as sp
import tempfile
from pathlib import Path
from unittest.mock import patch

import m5_handshake as bench
from m4_parallel_exec import ROOT, sdk
from sdk_paths import generate, m0


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--windows", action="store_true")
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    platform = "windows-x64" if args.windows else "linux-x64"
    suffix = ".exe" if args.windows else ""
    bindir = "bin" if args.windows else "examples"
    reference = args.reference.resolve(strict=True)
    old, beta = "0.2.0", "0.12.0-beta.2"
    assert m0.source_version() == beta
    expected = {}
    for line in (ROOT / "docs/m1/SHA256SUMS.txt").read_text(encoding="utf-8-sig").splitlines():
        hash_value, name = line.split("  ", 1)
        expected[ROOT / name] = hash_value
    rows, evidence = [], {old: {}, beta: {}}
    with tempfile.TemporaryDirectory(prefix="m1-p67-", dir=ROOT / "build/m5") as temp, \
            tempfile.TemporaryDirectory(prefix=".m5-p67-", dir=Path.home()) as private:
        work, keys = Path(temp), Path(private)
        packages = {old: {}, beta: {}}
        for role, src in m0.ROLES.items():
            stable = src / "packages/m1" / platform
            staged = work / "m1" / role
            library = Path("bin") / f"sshhs_{role}.dll" if args.windows else Path("lib") / f"libsshhs_{role}.so"
            for path in (stable / library.parent).glob("*"):
                assert digest(path) == expected[path]
                (staged / library.parent).mkdir(parents=True, exist_ok=True)
                shutil.copyfile(path, staged / library.parent / path.name)
            (staged / bindir).mkdir(parents=True, exist_ok=True)
            exe = role + suffix
            shutil.copy2(ROOT / "build/m1" / platform / exe, staged / bindir / exe)
            if not args.windows:
                # The original M1 C program links the role library via its archived RUNPATH.
                loaded = sp.check_output(["ldd", staged / bindir / exe], text=True)
                assert str(stable / library) in loaded, loaded
            packages[old][role] = staged
            packages[beta][role] = sdk(role, args.windows)
            for version in (old, beta):
                base = packages[version][role]
                evidence[version][role] = {"library_sha256": digest(base / library),
                                           "driver_sha256": digest(base / bindir / exe)}
        for name in ("host", "user"):
            generate(keys, name, "ssh-keygen")
            for ext in (".seed", ".pub.raw"):
                shutil.copyfile(keys / (name + ext), work / (name + ext))
        (keys / "known").write_text("m5-bench " + (keys / "host.pub").read_text())
        (keys / "sshd_config").write_text(
            f"HostKey {keys}/host\nAuthorizedKeysFile {keys}/user.pub\nAllowUsers {getpass.getuser()}\n"
            "KexAlgorithms curve25519-sha256\nCiphers aes256-gcm@openssh.com\nAuthenticationMethods publickey\n"
            "PermitRootLogin no\nPermitUserRC no\nPrintMotd no\nDisableForwarding yes\nLogLevel VERBOSE\n"
            "ForceCommand printf 'M1-OUT\\n'; exit 23\n")
        ssh = keys / "ssh-classical"
        ssh.write_text("#!/bin/sh\nexec " + shlex.quote(str(reference / "ssh")) +
                       ' -oKexAlgorithms=curve25519-sha256 -oCiphers=aes256-gcm@openssh.com "$@"\n')
        ssh.chmod(0o700)
        cases = [("OpenSSH", "openssh"), (old, "client"), (beta, "client"), (old, "server"), (beta, "server")]
        for repeat in range(21):
            for version, role in cases[repeat % 5:] + cases[:repeat % 5]:
                if role == "openssh":
                    result = bench.run_case(work, keys, role, args.windows, ssh, reference / "sshd")
                else:
                    # Select only the on-disk fixture. Transport, clocks, peers and assertions are shared.
                    with patch.object(bench, "sdk", side_effect=lambda name, windows, sdks=packages[version]: sdks[name]):
                        result = bench.run_case(work, keys, "hotstone-" + role, args.windows, ssh, reference / "sshd")
                rows.append(dict(version=version, role=role, repeat=repeat, **result))
    summary = []
    for version, role in cases:
        series = [r for r in rows if (r["version"], r["role"]) == (version, role) and r["repeat"] > 0]
        assert len(series) == 20
        fields = {}
        for key in ("startup_ns", "kex_ns", "server_auth_ns", "client_auth_ns"):
            if (role, key) in (("client", "client_auth_ns"), ("server", "server_auth_ns")):
                continue
            values = sorted(r[key] / 1e6 for r in series)
            fields[key[:-3] + "_ms"] = {"p50": statistics.median(values), "p95": values[math.ceil(.95 * len(values)) - 1]}
        summary.append(dict(version=version, role=role, **fields))
    report = {
        "platform": platform,
        "reference": sp.run([reference / "ssh", "-V"], capture_output=True, check=True, text=True).stderr.strip(),
        "kex": "curve25519-sha256", "cipher": "aes256-gcm@openssh.com",
        "libraries": evidence, "warmup_repeat": 0, "measured_repeats": 20, "summary": summary, "rows": rows,
    }
    args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(platform, "105 verified logins including 5 warmups.", flush=True)


if __name__ == "__main__":
    main()
