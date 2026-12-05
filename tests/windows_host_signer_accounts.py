"""TXT-PRIV-W2: host signer and network worker under two separate regular Windows accounts.

Requires tests/windows_host_signer_accounts_setup.ps1 running in an elevated PowerShell. Run this
script as the normal, non-elevated tester account. The signer runs as the tester; the setup script
starts the network worker as the temporary worker account, which cannot read the private host key.
"""

import argparse
import json
import os
import secrets
import shutil
import socket
import subprocess as sp
import sys
import time
from pathlib import Path

from windows_host_signer import check_anonymous_denial

LAUNCHER = r'''
import json, os, subprocess, sys
from pathlib import Path
out = Path.cwd()
job = json.loads((Path(__file__).with_name("job.json")).read_text())
sid = subprocess.run(["whoami", "/user", "/fo", "csv", "/nh"], capture_output=True, text=True,
                     check=True).stdout.strip().split(",")[-1].strip('"')
TRACE = """
import runpy, sys
report, sys.argv = sys.argv[1], sys.argv[2:]
seen = []
mon = sys.monitoring
def raised(code, offset, exc):
    if isinstance(exc, OSError) and not isinstance(exc, FileNotFoundError) and len(seen) < 50:
        seen.append(f"{code.co_filename}:{sys._getframe(1).f_lineno} {code.co_qualname}: {exc!r}")
mon.use_tool_id(3, "hs-trace")
mon.register_callback(3, mon.events.RAISE, raised)
mon.set_events(3, mon.events.RAISE)
try:
    runpy.run_path(sys.argv[0], run_name="__main__")
finally:
    open(report, "w").write(chr(10).join(seen))
"""
probe = {"sid": sid, "read_denied": {}, "write_denied": {}}
for path in job["read_denied"]:
    try:
        open(path, "rb").close(); probe["read_denied"][path] = False
    except PermissionError:
        probe["read_denied"][path] = True
for folder in job["write_denied"]:
    target = Path(folder) / ("worker-probe-" + job["id"])
    try:
        target.write_bytes(b"x"); target.unlink(); probe["write_denied"][folder] = False
    except PermissionError:
        probe["write_denied"][folder] = True
(out / ("probe-" + job["id"] + ".json")).write_text(json.dumps(probe))
# Record where OSErrors are raised inside the driver; it reports only the message.
argv = [job["argv"][0], "-B", "-c", TRACE, str(out / ("raises-" + job["id"] + ".txt")), *job["argv"][2:]]
with open(out / ("worker-" + job["id"] + ".log"), "wb") as log:
    rc = subprocess.run(argv, cwd=job["cwd"], stdin=subprocess.DEVNULL, stdout=log,
                        stderr=subprocess.STDOUT, timeout=120).returncode
(out / ("exit-" + job["id"] + ".txt")).write_text(str(rc))
'''


def ps(command):
    return sp.check_output(["powershell.exe", "-NoProfile", "-Command", command], text=True).strip()


def protect(path, tester):
    """Private keys: only the tester, SYSTEM and Administrators."""
    sp.run(["icacls", str(path), "/inheritance:r", "/grant:r", f"*{tester}:F",
            "*S-1-5-18:F", "*S-1-5-32-544:F"], check=True, stdout=sp.DEVNULL)


def wait_for(path, predicate, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists() and predicate(path.read_text(errors="replace")):
            return path.read_text(errors="replace")
        time.sleep(0.2)
    raise TimeoutError(f"{path} not ready: {path.read_text(errors='replace') if path.exists() else 'missing'}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sdk", type=Path, required=True, help="installed Windows server SDK (folder with bin/)")
    parser.add_argument("--worker", default="hs-worker")
    parser.add_argument("--root", type=Path, default=Path(r"C:\HotStoneTest"))
    parser.add_argument("--wait-ready", type=int, default=0, metavar="SECONDS",
                        help="wait for <root>/ready from the elevated setup script")
    args = parser.parse_args()
    ready = args.root / "ready"
    started = time.time() if args.wait_ready else 0
    deadline = time.monotonic() + args.wait_ready

    def fresh():
        # Ignore a ready marker left over from an interrupted earlier run.
        try:
            return ready.stat().st_mtime >= started
        except FileNotFoundError:
            return False

    while not fresh() and time.monotonic() < deadline:
        time.sleep(1)
    if not fresh():
        parser.error(f"{ready} missing: run tests/windows_host_signer_accounts_setup.ps1 as administrator")
    status = "FAIL"
    try:
        message = run_test(args)
        status = "PASS"
        print(message, flush=True)
    finally:
        # Lets the elevated setup script clean up immediately.
        (args.root / "done").write_text(status)


def run_test(args):
    root = args.root
    tester = ps("[Security.Principal.WindowsIdentity]::GetCurrent().User.Value")
    worker_sid = ps(f"(Get-LocalUser -Name '{args.worker}').SID.Value")
    assert tester != worker_sid

    venv = root / "venv"
    python = venv / "Scripts/python.exe"
    if not python.exists():
        sp.run([sys.executable, "-m", "venv", str(venv)], check=True)
        sp.run([str(python), "-m", "pip", "install", "-q", "--disable-pip-version-check", "cryptography"], check=True)
    (root / "worker_launch.py").write_text(LAUNCHER)

    run = root / "run"
    shutil.rmtree(run, ignore_errors=True)
    sdk = run / "sdk"
    shutil.copytree(args.sdk / "bin", sdk)
    for key in ("host", "user"):
        sp.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key], cwd=run, check=True, timeout=10)
        protect(run / key, tester)
    (run / "known_hosts").write_bytes(b"signer.test " + (run / "host.pub").read_bytes())
    out = root / "worker-out"
    for old in out.glob("*"):
        old.unlink()
    driver = sdk / "hotstone-testserver.py"
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        port = str(reserve.getsockname()[1])

    for match in (False, True):
        job_id = secrets.token_hex(6)
        name = secrets.token_hex(12)
        signer_cmd = [str(python), "-B", str(sdk / "host_signer_windows.py"), "--pipe", name,
                      "--worker-sid", worker_sid, "--host-key", "host"]
        with sp.Popen(signer_cmd, cwd=run, stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.PIPE, text=True) as signer:
            try:
                assert signer.stdout.readline().strip() == "Host signer ready", signer.stderr.read()
                check_anonymous_denial(name, run / "host")
                worker = [str(python), "-B", str(driver), "--port", port, "--public-key", "user.pub",
                          "--library", str(sdk / "sshhs_server.dll"), "--windows-host-signer", name,
                          "--signer-public", "host.pub" if match else "user.pub"]
                (root / "job.json").write_text(json.dumps({
                    "id": job_id, "argv": worker, "cwd": str(run),
                    "read_denied": [str(run / "host"), str(run / "user")],
                    "write_denied": [str(run), str(sdk), str(root / "venv")]}))
                (root / f"launch-{job_id}").write_text(job_id)
                try:
                    probe = json.loads(wait_for(out / f"probe-{job_id}.json", bool, 30))
                except TimeoutError as error:
                    for extra in sorted(out.glob(f"*{job_id}*")):
                        error.add_note(f"{extra.name}: {extra.read_text(errors='replace')[-2000:]}")
                    raise
                assert probe["sid"] == worker_sid, probe
                assert all(probe["read_denied"].values()) and all(probe["write_denied"].values()), probe
                log = out / f"worker-{job_id}.log"
                if not match:
                    rc = int(wait_for(out / f"exit-{job_id}.txt", bool, 30))
                    raises = out / f"raises-{job_id}.txt"
                    assert rc != 0 and "pinned public" in log.read_text(errors="replace"), (
                        log.read_text(errors="replace"), raises.read_text() if raises.exists() else "")
                    continue
                try:
                    wait_for(log, lambda text: "Listening on " in text, 30)
                except TimeoutError as error:
                    raises = out / f"raises-{job_id}.txt"
                    error.add_note(raises.read_text() if raises.exists() else "no raise report")
                    raise
                result = sp.run(["ssh", "-F", "none", "-nT", "-p", port, "-i", "user", "-o", "BatchMode=yes",
                                 "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
                                 "-o", "StrictHostKeyChecking=yes", "-o", "HostKeyAlias=signer.test",
                                 "-o", "UserKnownHostsFile=known_hosts", "-o", "GlobalKnownHostsFile=none",
                                 "hotstone@127.0.0.1", "hotstone-test"],
                                cwd=run, capture_output=True, timeout=20, check=True)
                assert result.stdout.strip() == b"HotStone SSH test OK", result
                assert int(wait_for(out / f"exit-{job_id}.txt", bool, 15)) == 0, log.read_text()
                assert signer.wait(timeout=10) == 0, signer.stderr.read()
            finally:
                if signer.poll() is None:
                    signer.terminate()
                signer.wait(timeout=5)
    return (f"TXT-PRIV-W2 signer {tester}, worker {worker_sid} via Secondary Logon: worker denied read of both private keys "
          "and write to run, SDK and venv; anonymous token denied key and pipe; wrong pin rejected; "
          "pinned OpenSSH exec passed")


if __name__ == "__main__" and os.name == "nt":
    main()
