"""Recover the pinned build inputs from an unmodified Preview 12-4 archive.

It includes the unchanged hotstone.3 native package. tools/build_native.py rebuilds
that package from the frozen Preview 12-2 tree plus docs/native-f01.patch.
"""
import argparse
from hashlib import sha256
from io import BytesIO
from pathlib import Path, PurePosixPath
import tarfile

ROOT = Path(__file__).resolve().parents[1]
NAME = "hotstone-server-setup_0.1.0~preview.12-4_debian13-amd64"
PIN = "b2d8d9e7d3bbbdcdf74561201a7539bc5064cdda8659a68d98a433bf61fe0927"
NATIVE = "libsshhs-server1_0.12.0~beta.3+hotstone.3-1_amd64.deb"


def import_release(archive):
    payload = archive.read_bytes()
    if sha256(payload).hexdigest() != PIN:
        raise ValueError("Expected the original Preview 12-4 archive. No files imported.")
    inputs = {}
    with tarfile.open(fileobj=BytesIO(payload), mode="r:gz") as source:
        for item in source:
            if not item.isfile():
                continue
            path = PurePosixPath(item.name).relative_to(NAME)
            if path.name in ("", ".", "..") or ".." in path.parts:
                raise ValueError("Unexpected archive path")
            if str(path) == "hotstone-login_0.1.0~preview.12-4_amd64.deb":
                targets = [ROOT / "vendor" / "rollback" / path.name]
            elif str(path) == NATIVE:
                targets = [ROOT / "vendor" / NATIVE]
            elif path.parent == PurePosixPath("rollback") and path.suffix == ".deb":
                targets = [ROOT / "vendor" / "rollback" / path.name]
                if path.name.startswith("libsshhs-server1_"):
                    targets.append(ROOT / "vendor" / path.name)
            else:
                continue
            content = source.extractfile(item).read()
            for target in targets:
                if target.resolve() != target or target in inputs:
                    raise ValueError(f"Unsafe or duplicate destination {target}")
                if target.exists() and target.read_bytes() != content:
                    raise FileExistsError(f"Existing input differs at {target}")
                inputs[target] = content
    for target, content in inputs.items():
        target.parent.mkdir(parents=True, exist_ok=True)
        if not target.exists():
            with target.open("xb") as output:
                output.write(content)
    print(f"Verified {len(inputs)} release inputs. Run python3 -B tools/build.py.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    import_release(parser.parse_args().archive)
