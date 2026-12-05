"""Verify the signed release, package indices and reproducibility of the four SDK ZIPs."""

import gzip
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from email.parser import Parser
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import apt_quelle as apt

KEY_SHA256 = "432c916abff55fffadb4998b232b398ae51b8a160ec937febfd251cc38e4b2b6"
FINGERPRINT = "4B87A3AE07CAA79FD1A5AFD6E507539493F54E42"


def verify_signature(key, *files):
    status = subprocess.check_output(
        ["gpgv", "--status-fd", "1", "--keyring", key, *files], text=True
    )
    assert f"[GNUPG:] VALIDSIG {FINGERPRINT} " in status, files


def check_suite(repo, key, suite, version):
    dist = repo / "dists" / suite
    verify_signature(key, dist / "InRelease")
    verify_signature(key, dist / "Release.gpg", dist / "Release")
    signed_release = subprocess.check_output(
        ["gpgv", "--keyring", key, "--output", "-", dist / "InRelease"], stderr=subprocess.DEVNULL
    )
    assert signed_release == (dist / "Release").read_bytes()
    release = Parser().parsestr((dist / "Release").read_text())
    assert release["Codename"] == suite
    assert (release["NotAutomatic"] == "yes") == (suite == "trixie-preview")
    index = dist / "main/binary-amd64/Packages"
    compressed = index.with_suffix(".gz")
    signed_indices = set()
    for row in release["SHA256"].splitlines():
        if row.strip():
            digest, size, name = row.split()
            path = dist / name
            data = path.read_bytes()
            assert len(data) == int(size) and hashlib.sha256(data).hexdigest() == digest, name
            if path in (index, compressed):
                assert (path.parent / "by-hash/SHA256" / digest).read_bytes() == data
                signed_indices.add(path)
    assert signed_indices == {index, compressed}
    assert gzip.decompress(compressed.read_bytes()) == index.read_bytes()
    entries = [Parser().parsestr(part) for part in index.read_text().strip().split("\n\n")]
    expected = {"hotstone-testserver"} | {
        "libsshhs-" + role + suffix for role in ("client", "server") for suffix in ("", "1", "-dev")
    }
    assert len(entries) == len(expected) and {e["Package"] for e in entries} == expected
    for entry in entries:
        path = repo / entry["Filename"]
        assert path.stat().st_size == int(entry["Size"]) and entry["Version"] == version
        assert hashlib.sha256(path.read_bytes()).hexdigest() == entry["SHA256"], path
    assert {repo / e["Filename"] for e in entries} == set((repo / "pool").rglob("*.deb"))
    print(f"{suite}: {len(entries)} packages, valid until {release['Valid-Until']}", flush=True)


def check_sdks(repo, key, work, release):
    sdk = repo / "sdk" / release
    manifest = sdk / "SHA256SUMS"
    verify_signature(key, manifest.with_suffix(".sig"), manifest)
    names = set()
    for line in manifest.read_text().splitlines():
        digest, name = line.split()
        archive = sdk / name
        assert hashlib.sha256(archive.read_bytes()).hexdigest() == digest, name
        with zipfile.ZipFile(archive) as contents:
            assert contents.testzip() is None
            assert contents.read("include/libsshHS.h") == (apt.ROOT / "include/libsshHS.h").read_bytes()
            assert all(i.date_time == (1980, 1, 1, 0, 0, 0) for i in contents.infolist())
            if "linux-x64" in name:
                driver = "examples/" + ("client" if "-client-" in name else "server")
                member = apt.sdk_archive_member(driver, release)
                assert (contents.getinfo(member).external_attr >> 16) & 0o111 == 0o111
        names.add(name)
    assert names == {f"libsshhs-{role}-{release}-{platform}.zip"
                     for role in ("client", "server") for platform in ("linux-x64", "windows-x64")}
    # Repack the same bytes from another directory with different modification times.
    roots = {}
    for role, folder in apt.m0.ROLES.items():
        root = work / "retimed" / role
        relative = Path("packages") / apt.m0.sdk_milestone(release)
        shutil.copytree(folder / relative, root / relative)
        for path in (root / relative).rglob("*"):
            if path.is_file():
                os.utime(path, (978307200, 978307200))
        roots[role] = root
    with patch.object(apt.m0, "ROLES", roots):
        rebuilt = apt.sdk_manifest(work / "rebuilt")
    assert rebuilt.read_bytes() == manifest.read_bytes()
    print("All four SDK ZIPs match the signed manifest after repacking.", flush=True)


def main():
    release = apt.m0.source_version()
    bundle = apt.DOCS / f"libsshHS-{release}-APT-Upload.zip"
    with tempfile.TemporaryDirectory() as scratch:
        work = Path(scratch)
        repo = work / "repo"
        with zipfile.ZipFile(bundle) as archive:
            assert archive.testzip() is None
            assert all(".." not in Path(n).parts and not Path(n).is_absolute() for n in archive.namelist())
            archive.extractall(repo)
        key = repo / apt.KEYFILE
        assert hashlib.sha256(key.read_bytes()).hexdigest() == KEY_SHA256
        for suite in ("trixie", "trixie-preview"):
            check_suite(repo, key, suite, apt.deb_version(release))
        check_sdks(repo, key, work, release)
    print(f"{hashlib.sha256(bundle.read_bytes()).hexdigest()}  {bundle.name}")


if __name__ == "__main__":
    main()
