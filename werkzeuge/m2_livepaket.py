"""Create the relocatable Linux test archive from the installed role packages."""

import gzip
import hashlib
import io
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NAME = "hotstone-0.3.0-linux-x64"


def main():
    files = {}
    for folder, role in (
        ("Client Bibiliothek", "client"),
        ("Server Bibliothek", "server"),
    ):
        sdk = ROOT / folder / "paket/m2/linux-x64"
        for source in sdk.rglob("*"):
            if source.is_file():
                files[role + "/" + source.relative_to(sdk).as_posix()] = source
    for name in ("m2_test.py", "m1_test.py"):
        files[name] = ROOT / "werkzeuge" / name
    files["m1_sshd.py"] = ROOT / "tests/m1_sshd.py"
    files["README.md"] = ROOT / "docs/m2/Linux-Livetest.md"
    destination = ROOT / "docs/m2" / (NAME + "-livetest.tar.gz")
    with (
        destination.open("wb") as stream,
        gzip.GzipFile(filename="", fileobj=stream, mode="wb", mtime=0) as compressed,
        tarfile.open(fileobj=compressed, mode="w") as archive,
    ):

        def add(name, data):
            info = tarfile.TarInfo(NAME + "/" + name)
            info.size = len(data)
            info.mode = 0o755 if "/beispiel/" in name else 0o644
            archive.addfile(info, io.BytesIO(data))

        manifest = []
        for name, source in sorted(files.items()):
            data = source.read_bytes()
            manifest.append(hashlib.sha256(data).hexdigest() + "  " + name)
            add(name, data)
        add("SHA256SUMS", ("\n".join(manifest) + "\n").encode())
    print(destination.name, hashlib.sha256(destination.read_bytes()).hexdigest())


if __name__ == "__main__":
    main()
