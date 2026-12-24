"""Build the daily login applications against the native packages of the same release."""
import hashlib
import os
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path

from debian_pakete import deb_version, documents, manual, md5sums

ROOT = Path(__file__).resolve().parents[1]
CLIENT = ROOT / "client" / "login"
SERVER = ROOT / "server" / "login"
REL = "0.12.0-beta.4"
APP = "0.1.0~preview.1-3"
OUT = ROOT / "output" / "login"
BINDING = ROOT / "bindings/python/libsshhs.py"
CLIENT_FILES = [CLIENT / name for name in ("hotstone.py", "file_transfer.py", "login_keys.py", "hotstone_console.py",
                                          "login_banner.txt")]
CLIENT_FILES += [BINDING]
SERVER_FILES = [SERVER / name for name in ("hotstone_logind.py", "channel.py", "enroll.py", "listener_config.py", "sftp_service.py")]
SERVER_FILES += [SERVER.parent / "examples/sftp_root.py", SERVER.parent / "examples/forward_endpoints.py",
                 CLIENT / "login_keys.py", BINDING]
ABOUT = {
    True: (" Runs the login shell, commands and SFTP of one Linux account for one authorized",
           " Ed25519 key. A systemd socket starts a separate process for each connection."),
    False: (" Opens login shells, runs commands and transfers files through libsshHS. Each",
            " connection profile pins the host key of its server."),
}
EPOCH = "1796601600"
RUNTIME_FILES = {
    "python-3.14.10-embed-amd64.zip": "90905e64a840557d8c1bc4f5b74db3d7ee85e3ffb217611cac1c7813acea4159",
    "cryptography-51.0.1-cp311-abi3-win_amd64.whl": "4cff43c6fde29acf0466adca952a9be5832e08fc4486d2e2bc500578b15c4854",
    "bcrypt-5.1.0-cp39-abi3-win_amd64.whl": "d9e79c79748f58817e1b74dcf9b6d838b6079e4b6a5065bb8a2dd8dcc4e62629",
    "cffi-2.1.1-cp314-cp314-win_amd64.whl": "3222ba5d678f80a030e6afbcc33dc1ae5cb45facabb61cee2c7016b8432fde48",
    "pycparser-3.12-py3-none-any.whl": "a076f3f489b39b43ed13563a1dafe42447445bec2e294154ec5c57fcdda4c85e",
}


def install(source, destination):
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, destination)
    destination.chmod(0o644)


def deb(stage, server, output):
    name = "hotstone-login" if server else "hotstone-client"
    role = "server" if server else "client"
    tree = stage / name
    appdir = Path("usr/lib") / name
    for path in SERVER_FILES if server else CLIENT_FILES:
        install(path, tree / appdir / path.name)
    if server:
        for unit in ("hotstone-login.socket", "hotstone-login@.service"):
            install(SERVER / unit, tree / "usr/lib/systemd/system" / unit)
    script = "enroll.py" if server else "hotstone.py"
    command = tree / "usr/bin" / ("hotstone-login-setup" if server else "hotstone")
    command.parent.mkdir(parents=True)
    command.write_text(f'#!/bin/sh\nexec /usr/bin/python3 -I -B /{appdir}/{script} "$@"\n')
    command.chmod(0o755)
    if server:
        listener = command.with_name("hotstone-login-listen")
        listener.write_text('#!/bin/sh\nexec /usr/bin/python3 -I -B /usr/lib/hotstone-login/listener_config.py "$@"\n')
        listener.chmod(0o755)
        manual(tree, listener.name)
    manual(tree, command.name)
    os.environ.setdefault("SOURCE_DATE_EPOCH", EPOCH)
    documents(tree, name, APP, source=name)
    install(ROOT / "docs/login/Anleitung.md", tree / "usr/share/doc" / name / "Anleitung.md")
    control = tree / "DEBIAN/control"
    control.parent.mkdir()
    extra = ", systemd" if server else ", python3-bcrypt"
    control.write_text(f"Package: {name}\nVersion: {APP}\nArchitecture: amd64\nSection: net\nPriority: optional\n"
                       "Maintainer: libsshHS contributors <info@libsshhs.org>\n"
                       f"Depends: libsshhs-{role}1 (= {deb_version(REL)}), python3 (>= 3.11), python3-cryptography{extra}\n"
                       "Homepage: https://libsshhs.org/\n"
                       f"Description: HotStone SSH {'per-user login service' if server else 'shell and SFTP client'}\n"
                       + "\n".join(ABOUT[server]) + "\n", encoding="utf-8", newline="\n")
    md5sums(tree)
    for p in tree.rglob("*"):
        if p.is_dir():
            p.chmod(0o755)
    subprocess.run(["dpkg-deb", "--root-owner-group", "--build", tree, output / f"{name}_{APP}_amd64.deb"], check=True,
                   env={**os.environ, "SOURCE_DATE_EPOCH": EPOCH})


def windows(output):
    sdk_dir = ROOT / "output/sdk" / REL
    sdk = sdk_dir / f"libsshhs-client-{REL}-windows-x64.zip"
    expected = dict(line.split()[::-1] for line in (sdk_dir / "SHA256SUMS").read_text().splitlines())
    if hashlib.sha256(sdk.read_bytes()).hexdigest() != expected[sdk.name]:
        raise ValueError(f"Release digest mismatch for {sdk.name}")
    target = output / "hotstone-client-0.1.0-preview.1-r3-windows-x64.zip"
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as archive:
        def add(name, data):
            item = zipfile.ZipInfo(str(name).replace("\\", "/"), (1980, 1, 1, 0, 0, 0))
            item.create_system = 3
            item.external_attr = 0o100644 << 16
            archive.writestr(item, data, compress_type=zipfile.ZIP_DEFLATED)
        for file in CLIENT_FILES:
            add(file.name, file.read_bytes())
        with zipfile.ZipFile(sdk) as role:
            for name in sorted(role.namelist()):
                if name.startswith("bin/") and name.endswith(".dll"):
                    add(name, role.read(name))
                elif name.startswith(("licenses/", "lizenzen/")) and not name.endswith("/"):
                    add("licenses/" + name.split("/", 1)[1], role.read(name))
            add("LICENSE", role.read("LICENSE"))
        add("Anleitung.md", (ROOT / "docs/login/Anleitung.md").read_bytes())
        for name, digest in RUNTIME_FILES.items():
            path = ROOT / "build/login-wheels" / name
            if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
                raise ValueError(f"Unexpected digest for {name}")
            prefix = "runtime/" if name.endswith(".zip") else "runtime/packages/"
            with zipfile.ZipFile(path) as source:
                for file in source.namelist():
                    if not file.endswith("/") and file != "python314._pth":
                        add(prefix + file, source.read(file))
        add("runtime/python314._pth", "python314.zip\r\n.\r\npackages\r\n")
        add("hotstone.cmd", '@echo off\r\n"%~dp0runtime\\python.exe" -I -B "%~dp0hotstone.py" %*\r\n'
                         'exit /b %errorlevel%\r\n')


if __name__ == "__main__":
    os.umask(0o022)
    OUT.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as work, tempfile.TemporaryDirectory(dir=OUT) as pending:
        pending = Path(pending)
        for server in (True, False):
            deb(Path(work), server, pending)
        windows(pending)
        packages = sorted(pending.iterdir())
        manifest = pending / "SHA256SUMS"
        manifest.write_text("".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n" for p in packages))
        for path in [*packages, manifest]:
            os.replace(path, OUT / path.name)
