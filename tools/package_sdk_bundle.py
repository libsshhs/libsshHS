"""Assemble the relocatable two-role SDK from the release's four native archives."""
import hashlib
import os
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VERSION = "0.12.0-beta.4"
ORIGINAL = ROOT / "output/sdk" / VERSION
DEST = ROOT / "output/sdk" / f"libsshHS-{VERSION}-SDK-standalone.zip"


def build():
    files = {}
    def add(name, data):
        if name in files and files[name] != data:
            raise ValueError(f"Conflicting SDK component {name}")
        files[name] = data

    manifest = dict(line.split()[::-1] for line in (ORIGINAL / "SHA256SUMS").read_text().splitlines())
    for role in ("client", "server"):
        for platform in ("linux-x64", "windows-x64"):
            archive = ORIGINAL / f"libsshhs-{role}-{VERSION}-{platform}.zip"
            if hashlib.sha256(archive.read_bytes()).hexdigest() != manifest[archive.name]:
                raise ValueError(f"Release digest mismatch for {archive.name}")
            with zipfile.ZipFile(archive) as source:
                for name in source.namelist():
                    if name.startswith(("lib/", "bin/")) and name.endswith((".so", ".so.1", ".dll", ".lib")):
                        add(platform + "/" + name, source.read(name))
                    elif name.startswith(("licenses/", "lizenzen/")) and not name.endswith("/"):
                        add("licenses/" + name.split("/", 1)[1], source.read(name))
                    elif name in ("include/libsshHS.h", "LICENSE"):
                        add(name, source.read(name))
    for target, path in (("lib/cmake/libsshHS/libsshHSConfig.cmake", "cmake/libsshHSConfig.cmake"),
                         ("python/libsshhs.py", "bindings/python/libsshhs.py"),
                         ("README.md", "docs/login/SDK.md")):
        add(target, (ROOT / path).read_bytes())
    add("SHA256SUMS", "".join(f"{hashlib.sha256(data).hexdigest()}  {name}\n"
                              for name, data in sorted(files.items())).encode())
    with tempfile.NamedTemporaryFile(dir=DEST.parent, delete=False) as tmp:
        path = Path(tmp.name)
    try:
        with zipfile.ZipFile(path, "w") as archive:
            for name, data in sorted(files.items()):
                item = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
                item.create_system = 3
                item.external_attr = 0o100644 << 16
                archive.writestr(item, data, compress_type=zipfile.ZIP_DEFLATED)
        with zipfile.ZipFile(path) as archive:
            if archive.testzip() is not None:
                raise ValueError("Invalid SDK archive")
        os.replace(path, DEST)
    finally:
        path.unlink(missing_ok=True)
    print(f"{DEST.name}  SHA256 {hashlib.sha256(DEST.read_bytes()).hexdigest()}")


if __name__ == "__main__":
    build()
