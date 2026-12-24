"""Handle account-owned keys strictly as the Linux login user."""
import json
import os
from pathlib import Path
import pwd
import stat
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from hotstone_logind import check_directory, configuration
from listener_config import atomic_file
from login_keys import fingerprint, generate, public_line, login_public as public_key, login_bytes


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
    if source.startswith(("ssh-ed25519 ", "sk-ssh-ed25519@openssh.com ")):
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
    if login_bytes(host) == login_bytes(login):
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
    if public_line(configuration(directory, authorized, enrollment=True)) != data:
        raise ValueError("The installed login key differs from the reviewed key.")


def restore(work, directory, authorized):
    record = work / "previous.json"
    if not record.is_file():
        return
    previous = json.loads(record.read_text())
    if isinstance(previous, dict):
        if previous.get("schema") != 2 or set(previous) != {"schema", "authorized_mode"}:
            raise ValueError("Invalid key recovery journal")
        targets = [(authorized, previous["authorized_mode"], work / "old-authorized")]
    else:
        # Compatibility with the three-file journal written by Preview 2.
        if not isinstance(previous, list) or len(previous) != 3:
            raise ValueError("Invalid key recovery journal")
        targets = [(path, previous[index], work / f"old-{index}")
                   for index, path in enumerate(key_files(directory, authorized))]
    # Validate the entire plan and read every required backup before removing
    # or replacing any file. A missing later entry must leave earlier files intact.
    plan = []
    for path, mode, backup in targets:
        if mode is not None and (type(mode) is not int or not 0 <= mode <= 0o777):
            raise ValueError("Invalid key recovery mode")
        check_directory(path.parent)
        data = public_data(backup) if mode is not None else None
        if data == b"":
            raise ValueError("Empty key recovery file")
        plan.append((path, mode, data))
    for path, mode, data in plan:
        if mode is None:
            path.unlink(missing_ok=True)
        else:
            atomic_file(path, data)
            path.chmod(mode, follow_symlinks=False)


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
