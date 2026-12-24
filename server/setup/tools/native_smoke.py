#!/usr/bin/env python3
"""Run actual unprivileged SSH/SFTP/PTY checks with the bundled native DEB.

Extracts the DEB to a private temporary directory; it never installs packages,
changes accounts, edits /etc, or starts/stops a system service.  Test listeners
bind only to localhost on an automatically selected unprivileged port.  All
temporary host and login keys are deleted on exit.  JSON and text evidence
contain software hashes and test output, never private key contents.
"""

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import pwd
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src" / "hotstone-login"
sys.path.insert(0, str(SOURCE))

from libsshhs import Library
from login_keys import generate
from setup_config import Settings


def sha256(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def version(args):
    p = subprocess.run(args, capture_output=True, text=True, timeout=10)
    return (p.stdout + p.stderr).strip()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package", type=Path, default=ROOT / "vendor/libsshhs-server1_0.12.0~beta.3+hotstone.3-1_amd64.deb")
    parser.add_argument("--output-dir", type=Path, default=ROOT / "test-results")
    args = parser.parse_args(argv)
    if os.getuid() == 0:
        parser.error("Run this test as an ordinary Linux user, not root.")
    if platform.system() != "Linux":
        parser.error("This test requires Linux.")
    for program in ("dpkg-deb", "ssh", "sftp"):
        if not shutil.which(program):
            parser.error(f"Missing required program: {program}")
    account = pwd.getpwuid(os.getuid())
    package = args.package.resolve(strict=True)
    started = time.monotonic()
    evidence = {
        "test": "HotStone native local SSH/SFTP/PTY smoke test",
        "started_at_utc": datetime.now(timezone.utc).isoformat(),
        "status": "running",
        "environment": {"uid": os.getuid(), "account": account.pw_name, "kernel": platform.release(),
                        "machine": platform.machine(), "python": platform.python_version(),
                        "openssh": version(["ssh", "-V"])},
        "native_package": {"name": package.name, "sha256_before": sha256(package),
                           "metadata": version(["dpkg-deb", "-f", str(package), "Package", "Version", "Architecture"])},
        "source_sha256": {path.name: sha256(path) for path in sorted(SOURCE.glob("*.py"))},
        "variants": [],
        "scope": ["Temporary package extraction only; no dpkg installation",
                  "Loopback listener and existing non-root Linux account",
                  "Actual native library, OpenSSH client, SSH commands, PTY and SFTP",
                  "No systemd boot, package-manager transaction or remote SSH migration tested",
                  "No Windows or macOS execution tested"],
    }
    old_umask = os.umask(0o077)
    try:
        # /tmp is intentionally unsuitable: the worker verifies every ancestor
        # of its private configuration directory against group/world writes.
        with tempfile.TemporaryDirectory(prefix=".hotstone-native-smoke-", dir=account.pw_dir) as temporary:
            base = Path(temporary)
            extracted = base / "native"
            subprocess.run(["dpkg-deb", "-x", str(package), str(extracted)], check=True,
                           capture_output=True, timeout=30)
            libraries = list(extracted.glob("usr/lib/*/libsshhs_server.so.1"))
            if len(libraries) != 1:
                raise RuntimeError("The native package must contain exactly one server DSO.")
            library = libraries[0]
            evidence["native_library"] = {"name": library.name, "sha256": sha256(library),
                                           "abi_version": Library("server", library).abi_version()}
            for enabled in (True, False):
                name = "sftp-and-banner-enabled" if enabled else "sftp-and-banner-disabled"
                work = base / name
                work.mkdir(mode=0o700)
                generate(work / "host_ed25519", None)
                if enabled:
                    shutil.copyfile(SOURCE / "login_banner.txt", work / "banner.txt")
                settings = Settings(user=account.pw_name, address="127.0.0.1", port=22222,
                                    authorized_key=work / "test-key.pub", sftp=enabled,
                                    banner=str(work / "banner.txt") if enabled else "",
                                    autostart=False, terminal="linux", destination="",
                                    language="en", ssh_policy="keep-active")
                settings.validate()
                config = work / "settings.toml"
                config.write_bytes(settings.dump())
                before = time.monotonic()
                result = subprocess.run([sys.executable, "-I", "-B", str(SOURCE / "setup_probe.py"),
                                         str(work), str(config), str(library)], capture_output=True,
                                        text=True, timeout=90, env={**os.environ, "LC_ALL": "C.UTF-8"})
                passes = [line for line in result.stdout.splitlines() if line.startswith("PASS  ")]
                item = {"name": name, "status": "passed" if result.returncode == 0 and len(passes) == 4 else "failed",
                        "returncode": result.returncode, "duration_seconds": round(time.monotonic() - before, 3),
                        "checks": passes, "stdout": result.stdout, "stderr": result.stderr,
                        "worker_log": (work / "worker.log").read_text(errors="replace") if (work / "worker.log").exists() else ""}
                evidence["variants"].append(item)
                print(item["status"].upper() + " " + name, flush=True)
                for check in passes:
                    print("  " + check, flush=True)
                if item["status"] != "passed":
                    print(result.stderr, file=sys.stderr, flush=True)
            evidence["status"] = "passed" if all(v["status"] == "passed" for v in evidence["variants"]) else "failed"
        evidence["temporary_key_material_removed"] = True
    except Exception as error:
        evidence["status"] = "failed"
        evidence["error"] = type(error).__name__ + ": " + str(error)
        print(evidence["error"], file=sys.stderr)
    finally:
        os.umask(old_umask)
        evidence["native_package"]["sha256_after"] = sha256(package)
        evidence["native_package"]["unchanged"] = evidence["native_package"]["sha256_before"] == evidence["native_package"]["sha256_after"]
        if not evidence["native_package"]["unchanged"]:
            evidence["status"] = "failed"
        evidence["duration_seconds"] = round(time.monotonic() - started, 3)
        evidence["finished_at_utc"] = datetime.now(timezone.utc).isoformat()
        args.output_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        (args.output_dir / "native-smoke.json").write_text(json.dumps(evidence, indent=2, ensure_ascii=False) + "\n")
        lines = [evidence["test"], "Result: " + evidence["status"],
                 "Native DEB SHA-256: " + evidence["native_package"]["sha256_before"],
                 "Native DEB unchanged: " + str(evidence["native_package"]["unchanged"])]
        for item in evidence["variants"]:
            lines.extend(["", item["name"] + ": " + item["status"], item["stdout"], item["stderr"],
                          "Worker diagnostics:", item["worker_log"]])
        if "error" in evidence:
            lines.extend(["", evidence["error"]])
        lines.extend(["", "Scope:", *["- " + scope for scope in evidence["scope"]]])
        (args.output_dir / "native-smoke.txt").write_text("\n".join(lines) + "\n")
    return 0 if evidence["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
