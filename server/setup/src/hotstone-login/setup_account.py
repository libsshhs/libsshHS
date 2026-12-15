"""Handle account-owned keys strictly as the Linux login user."""
import json
import os
from pathlib import Path
import pwd
import stat
import sys

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from hotstone_logind import check_directory, configuration, private_file
from listener_config import atomic_file
from login_keys import fingerprint, generate, public_line


def public_key(data):
    if len(data) > 16384 or len(data.strip().splitlines()) != 1 or not data.strip().startswith(b"ssh-ed25519 "):
        raise ValueError("Paste one public key line beginning with ssh-ed25519.")
    key = ser.load_ssh_public_key(data.strip())
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("Choose an Ed25519 key.")
    return key


def public_data(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("Choose a regular public key file.")
        data = stream.read(16385)
        if len(data) > 16384:
            raise ValueError("The public key file exceeds 16 KiB.")
        return data


def login_selection(source, authorized):
    saved = public_key(public_data(authorized)) if os.path.lexists(authorized) else None
    if source.startswith("ssh-ed25519 "):
        chosen = public_key(source.encode())
    elif source:
        chosen = public_key(public_data(Path(source).expanduser()))
    else:
        chosen = saved
    if chosen is None:
        raise ValueError("Paste the public key line from your computer.")
    return chosen, fingerprint(saved) if saved is not None else ""


def prepare(work, directory, source, authorized):
    # A disposable self-test identity, never the production root-owned host key.
    host = generate(work / "host_ed25519", None)
    login, previous = login_selection(source, authorized)
    (work / "authorized-before").write_text(previous)
    if public_line(host) == public_line(login):
        raise ValueError("Choose a PC login key separate from the server host key.")
    (work / "login.pub").write_bytes(public_line(login))
    print(json.dumps({"host": fingerprint(host), "host_public": public_line(host).decode().strip(),
                      "client": fingerprint(login), "client_public": public_line(login).decode().strip(), "previous": previous}))


def key_files(directory, authorized):
    host = directory / "host_ed25519"
    paths = [host, directory / "host_ed25519.pub", authorized]
    if len(set(paths)) != 3:
        raise ValueError("Choose separate paths for the server identity and authorized login key.")
    return paths


def commit(work, directory, authorized):
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    check_directory(authorized.parent)
    old = public_data(authorized) if os.path.lexists(authorized) else None
    before = fingerprint(public_key(old)) if old is not None else ""
    if before != (work / "authorized-before").read_text():
        raise ValueError("The saved login key changed during setup. Review the keys again.")
    mode = stat.S_IMODE(authorized.stat(follow_symlinks=False).st_mode) if old is not None else None
    if old is not None:
        (work / "old-authorized").write_bytes(old)
    (work / "previous.json").write_text(json.dumps({"schema": 2, "authorized_mode": mode}))
    data = public_line(public_key((work / "login.pub").read_bytes()))
    atomic_file(authorized, data)
    if public_line(configuration(directory, authorized)) != data:
        raise ValueError("The installed login key differs from the reviewed key.")


def restore(work, directory, authorized):
    record = work / "previous.json"
    if record.is_file():
        previous = json.loads(record.read_text())
        if isinstance(previous, dict):
            if previous.get("schema") != 2 or set(previous) != {"schema", "authorized_mode"}:
                raise ValueError("Invalid key recovery journal")
            check_directory(authorized.parent)
            if previous["authorized_mode"] is None:
                authorized.unlink(missing_ok=True)
            else:
                atomic_file(authorized, (work / "old-authorized").read_bytes())
                authorized.chmod(previous["authorized_mode"], follow_symlinks=False)
            return
        # Recovery compatibility for a transaction started by Preview 2.
        for index, (path, mode) in enumerate(zip(key_files(directory, authorized), previous)):
            check_directory(path.parent)
            if mode is not None:
                atomic_file(path, (work / f"old-{index}").read_bytes())
                path.chmod(mode, follow_symlinks=False)
            else:
                path.unlink(missing_ok=True)


def main():
    if os.getuid() == 0:
        raise PermissionError("Run key management as the login account.")
    os.umask(0o077)
    action, folder, authfile = sys.argv[1:]
    directory = Path(pwd.getpwuid(os.getuid()).pw_dir) / ".config/hotstone-login"
    work, authorized = Path(folder), Path(authfile)
    if action == "inspect":
        chosen, previous = login_selection(sys.stdin.readline(16385).strip(), authorized)
        print(json.dumps({"client": fingerprint(chosen), "previous": previous}))
    elif action == "prepare":
        prepare(work, directory, sys.stdin.readline(16385).strip(), authorized)
    elif action == "commit":
        commit(work, directory, authorized)
    elif action == "restore":
        restore(work, directory, authorized)
    elif action == "banner":
        from setup_config import banner_template
        sys.stdout.write(banner_template(sys.stdin.readline().rstrip("\n")))
    else:
        raise ValueError("Unknown key action.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, TypeError) as error:
        sys.exit(str(error))
