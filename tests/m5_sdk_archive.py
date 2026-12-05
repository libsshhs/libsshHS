"""P35. Build independent C11 and C++20 consumers directly from the frozen M5 delivery."""
import hashlib
import os
import tempfile
import zipfile
from pathlib import Path

from sdk_paths import m0


def main():
    root = m0.ROOT
    version = "0.12.0-beta.2"
    manifest = {}
    for line in (root / "docs/m5/SHA256SUMS").read_text().splitlines():
        value, name = line.split("  ", 1)
        # The published manifest records paths relative to the original beta.2 checkout.
        manifest[root / name.replace("output/pruefung/", "output/verification/", 1)] = value
    def checked_zip(path):
        assert hashlib.sha256(path.read_bytes()).hexdigest() == manifest[path]
        return zipfile.ZipFile(path)
    with tempfile.TemporaryDirectory(prefix="m5-sdk-") as temp:
        work = Path(temp)
        packages = {}
        sources = root / f"output/verification/{version}/libsshHS-{version}-Pruefquellen.zip"
        with checked_zip(sources) as archive:
            for role, directory in (("client", "Client Bibiliothek"), ("server", "Server Bibliothek")):
                (work / f"{role}.c").write_bytes(archive.read(f"{directory}/beispiel/einbetten.c"))
            (work / "both.cpp").write_bytes(archive.read("tests/einbettung.cpp"))
        for role in m0.ROLES:
            path = root / f"output/sdk/{version}/libsshhs-{role}-{version}-{m0.PLATFORM}.zip"
            with checked_zip(path) as archive:
                archive.extractall(work / role)
            packages[role] = work / role
            print(m0.PLATFORM, role, manifest[path], flush=True)
        with open(os.devnull, "w") as log:
            run = m0.Run(work, log)
            for sanitize in (False, True):
                mode = "instrumented" if sanitize else "native"
                for role, package in packages.items():
                    m0.consumer(run, work / f"{role}.c", f"{role}-{mode}", {role: package}, sanitize=sanitize)
                m0.consumer(run, work / "both.cpp", f"both-{mode}", packages, sanitize=sanitize)
        print(f"P35 {m0.PLATFORM}: 6/6 C11 and C++20 consumer builds and runs from delivered archives passed.")


if __name__ == "__main__":
    main()
