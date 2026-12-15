"""OpenSSH client checks; installer acceptance uses the production root broker."""
from contextlib import contextmanager
from dataclasses import replace
import os
from pathlib import Path
import pwd
import socket
import subprocess as sp
import sys
import tempfile
import threading

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from setup_config import Settings, banner_template
from login_keys import generate, fingerprint, public_file


@contextmanager
def listener(work, library):
    children = []
    stop = threading.Event()
    args = [sys.executable, "-I", "-B", HERE / "hotstone_logind.py", "--self-test", "--config-dir", work,
            "--settings", work / "probe.toml", "--library", library]
    with socket.socket() as sock, (work / "worker.log").open("wb") as log:
        sock.bind(("127.0.0.1", 0))
        sock.listen()
        sock.settimeout(.2)
        def accept():
            while not stop.is_set():
                try:
                    conn, _ = sock.accept()
                except TimeoutError:
                    continue
                with conn:
                    children.append(sp.Popen(args, stdin=conn, stdout=sp.DEVNULL, stderr=log))
        thread = threading.Thread(target=accept)
        thread.start()
        try:
            yield sock.getsockname()[1]
        finally:
            stop.set()
            thread.join()
            for child in children:
                try:
                    child.wait(timeout=2)
                except sp.TimeoutExpired:
                    child.kill()
                    child.wait()


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def live(work, settings):
    import ipaddress
    address = ipaddress.ip_address(settings.address)
    host = ("::1" if address.version == 6 else "127.0.0.1") if address.is_unspecified else str(address)
    known = work / "live_known_hosts"
    keyname = host if settings.port == 22 else f"[{host}]:{settings.port}"
    # Public data is delivered over stdin by the privileged installer. All
    # writes into the user's work directory occur after dropping privileges.
    from setup_account import public_key
    from cryptography.hazmat.primitives import serialization
    supplied = sys.stdin.buffer.read(16385)
    if not supplied or len(supplied) > 16384:
        raise ValueError('A bounded explicit host public key is required')
    key = public_key(supplied)
    canonical = key.public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
    known.write_bytes(keyname.encode() + b" " + canonical + b"\n")
    p = sp.run(["ssh", "-F", "none", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
                "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={known}", "-o", "GlobalKnownHostsFile=none",
                "-o", "ConnectTimeout=5", "-i", work / "test-key", "-p", str(settings.port), "-l", settings.user,
                host, "true"], capture_output=True, timeout=12, env={**os.environ, "LC_ALL": "C"})
    require(p.returncode == 255 and b"Permission denied (publickey)" in p.stderr, "Live check failed. Verify the listener host key and the authorized login key.")
    print("PASS  Live endpoint presented the expected host key and rejected the temporary test key.")


def prepare_client(work):
    if os.getuid() == 0:
        raise PermissionError("Run client key preparation as the selected login account")
    os.umask(0o077)
    generate(work / "test-key", None)
    generate(work / "untrusted-key", None)
    return (work / "test-key.pub").read_bytes()


def endpoint_checks(work, settings, port, host_public):
    """The SSH client sees exactly the server path supplied by its caller."""
    from setup_account import public_key
    identity, wrong = work / "test-key", work / "untrusted-key"
    known = work / "known_hosts"
    known.write_bytes(f"[127.0.0.1]:{port} ".encode() + host_public)
    common = ["-F", "none", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
              "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={known}", "-o", "ConnectTimeout=5",
              "-o", "GlobalKnownHostsFile=none", "-o", "PreferredAuthentications=publickey"]
    peer = settings.user + "@127.0.0.1"
    def run(args, data=b""):
        return sp.run(args, input=data, capture_output=True, timeout=16, env={**os.environ, "LC_ALL": "C", "TERM": "xterm"})
    ssh = ["ssh", *common, "-p", str(port)]
    p = run([*ssh, "-i", identity, peer, "id -un"])
    require((p.returncode, p.stdout, p.stderr) == (0, (settings.user + "\n").encode(), b""),
            "Self-test failed for host identity, login key or Linux account: " +
            p.stderr.decode(errors="replace")[-200:])
    print("PASS  Host identity verified. Public-key login and remote command returned the selected account.", flush=True)
    p = run([*ssh, "-i", wrong, peer, "true"])
    require(p.returncode == 255 and b"Permission denied (publickey)" in p.stderr and not p.stdout,
            "An unrelated key was accepted or the rejection could not be verified.")
    print("PASS  An unrelated login key was rejected.", flush=True)
    p = run([*ssh, "-i", identity, "-tt", peer], b"printf 'HS%s\\n' READY; exit 23\n")
    out = p.stdout.replace(b"\r\n", b"\n")
    if p.returncode != 23 or b"HSREADY" not in out:
        logpath = work / "worker.log"
        log = logpath.read_bytes()[-500:].decode(errors="replace") if logpath.is_file() else ""
        raise RuntimeError(f"Interactive terminal self-test failed (exit {p.returncode}): "
                           f"{p.stderr[-300:]!r} {out[-300:]!r}\n{log}")
    if settings.banner:
        expected = banner_template(settings.banner).format(hostname=socket.gethostname(),
            fingerprint=fingerprint(public_key(host_public)), user=settings.user).encode()
        require(out.startswith(expected) and out.count(expected) == 1, "The server banner was missing or duplicated.")
    else:
        require(b"AUTHENTICATION SUCCESSFUL" not in out, "The default banner appeared while banners were disabled.")
    print("PASS  Interactive shell opened. Server banner " + ("appeared once." if settings.banner else "is disabled."), flush=True)
    sftp = ["sftp", *common, "-i", identity, "-P", str(port), "-b", "-", peer]
    if settings.sftp:
        home = pwd.getpwuid(os.getuid()).pw_dir
        with tempfile.TemporaryDirectory(dir=home, prefix=".hotstone-sftp-") as directory:
            remote = Path(directory).name + "/sample"
            (work / "upload").write_bytes(os.urandom(4097))
            batch = f'put "{work}/upload" {remote}\nget {remote} "{work}/download"\nrm {remote}\n'
            p = run(sftp, batch.encode())
            require(p.returncode == 0 and (work / "download").read_bytes() == (work / "upload").read_bytes(),
                    "The SFTP round trip failed.")
    else:
        p = run(sftp, b"quit\n")
        require(p.returncode != 0 and b"subsystem request failed" in p.stderr, "Could not verify rejection of SFTP requests.")
    print("PASS  " + ("SFTP upload and download matched byte for byte." if settings.sftp else "SFTP requests were rejected."))



def production_client(work, settings, port):
    if os.getuid() == 0 or not 1 <= port <= 65535:
        raise PermissionError("The production probe client requires the selected non-root account")
    from setup_account import public_key
    from cryptography.hazmat.primitives import serialization
    supplied = sys.stdin.buffer.read(16385)
    key = public_key(supplied)
    public = key.public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
    endpoint_checks(work, settings, port, public + b"\n")


def check(work, settings, library):
    """Legacy protocol-only harness, retained for explicitly scoped developer tests.

    The installer uses setup_production_probe.check instead. This function is
    never a production installation acceptance check.
    """
    prepare_client(work)
    candidate = replace(settings, authorized_key=work / "test-key.pub")
    (work / "probe.toml").write_bytes(candidate.dump())
    with listener(work, library) as port:
        endpoint_checks(work, settings, port, (work / "host_ed25519.pub").read_bytes())


if __name__ == "__main__":
    try:
        if sys.argv[1] == "--prepare":
            sys.stdout.buffer.write(prepare_client(Path(sys.argv[2])))
        elif sys.argv[1] == "--production-client":
            production_client(Path(sys.argv[2]), Settings.load(sys.argv[3]), int(sys.argv[4]))
        elif sys.argv[1] == "--live":
            live(Path(sys.argv[2]), Settings.load(sys.argv[3]))
        else:
            check(Path(sys.argv[1]), Settings.load(sys.argv[2]), Path(sys.argv[3]))
    except (OSError, RuntimeError, ValueError, sp.SubprocessError) as error:
        sys.exit(str(error))
