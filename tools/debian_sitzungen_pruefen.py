"""Send the seven development packages to one authenticated, unprivileged Debian test process."""
import argparse
import hashlib
import inspect
import shlex
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path


def check_on_server(expected_host, expected_user, version, digest, length):
    import getpass
    import hashlib
    import io
    import os
    import shutil
    import socket
    import subprocess
    import sys
    import tarfile
    import tempfile
    from pathlib import Path
    host = socket.gethostname().split(".")[0]
    if host != expected_host or getpass.getuser() != expected_user or os.geteuid() == 0:
        raise SystemExit("Unexpected target host or SSH account")
    os.umask(0o077)
    if not 0 < int(length) <= 16 * 1024 * 1024:
        raise SystemExit("Unexpected test archive size")
    data = sys.stdin.buffer.read(int(length) + 1)
    if len(data) != int(length) or hashlib.sha256(data).hexdigest() != digest:
        raise SystemExit("Test archive checksum mismatch")
    print(f"Host {host}, SSH account {expected_user}, archive SHA-256 {digest}", flush=True)
    with tempfile.TemporaryDirectory(prefix="libsshhs-sitzungen-") as tmp:
        root = Path(tmp)
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            members = archive.getmembers()
            if len(members) != 8:
                raise SystemExit("Expected the checker and seven packages")
            for entry in members:
                name = entry.name
                if (not entry.isfile() or Path(name).name != name or entry.size > 4 * 1024 * 1024
                        or not (name == "debian_package_sessions.py" or name.endswith(".deb"))):
                    raise SystemExit("Unexpected test archive member")
                with archive.extractfile(entry) as source, (root / name).open("xb") as target:
                    shutil.copyfileobj(source, target)
        query = ["dpkg-query", "-W", "-f=${binary:Package} ${Version} ${db:Status-Abbrev}\\n",
                 "libsshhs-client", "libsshhs-client-dev", "libsshhs-client1", "libsshhs-server",
                 "libsshhs-server-dev", "libsshhs-server1", "hotstone-testserver"]
        before = subprocess.check_output(query)
        subprocess.run([sys.executable, "-B", str(root / "debian_package_sessions.py"), str(root),
                        "--version", version, "--host", host], check=True)
        if subprocess.check_output(query) != before:
            raise SystemExit("Installed package state changed during the test")
        print(before.decode().strip())
        print("LIVE-SITZUNGEN PASS", flush=True)


def main(args):
    checker = Path(__file__).resolve().parents[1] / "tests/debian_package_sessions.py"
    packages = sorted(args.packages.glob("*.deb"))
    if len(packages) != 7:
        raise SystemExit("Expected exactly seven local .deb files")
    with tempfile.TemporaryFile() as bundle:
        with tarfile.open(fileobj=bundle, mode="w:gz") as archive:
            for p in (checker, *packages):
                archive.add(p, arcname=p.name)
        length = bundle.tell()
        bundle.seek(0)
        digest = hashlib.file_digest(bundle, "sha256").hexdigest()
        bundle.seek(0)
        code = inspect.getsource(check_on_server) + "\nimport sys\ncheck_on_server(*sys.argv[1:])\n"
        remote = shlex.join(["python3", "-B", "-c", code, args.expected_host, args.user,
                             args.version, digest, str(length)])
        cmd = ["ssh", "-T", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=10",
               "-p", str(args.port), f"{args.user}@{args.host}", remote]
        print(f"libsshHS | Debian-Pruefung {args.user} @ {args.expected_host}\n"
              "Die Anmeldung erfolgt direkt im Windows-OpenSSH-Client. Der Test entpackt sieben Pakete temporaer.",
              flush=True)
        with args.log.open("w", encoding="utf-8") as log:
            print(f"Expected {args.expected_host} as {args.user}, local package archive {digest}", file=log, flush=True)
            result = subprocess.run(cmd, stdin=bundle, stdout=log, check=False)
            print(f"ssh exit {result.returncode}", file=log, flush=True)
        print(args.log.resolve(), flush=True)
        return result.returncode


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--packages", required=True, type=Path)
    parser.add_argument("--version", required=True)
    parser.add_argument("--expected-host", required=True)
    parser.add_argument("--user", required=True)
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int, default=22)
    parser.add_argument("--log", required=True, type=Path)
    sys.exit(main(parser.parse_args()))
