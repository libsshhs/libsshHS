"""Create the upload ZIP for the signed HotStone trixie/amd64 APT repository."""

import argparse
import gzip
import hashlib
import os
import re
import shutil
import subprocess as sp
import sys
import tempfile
import zipfile
from pathlib import Path, PurePosixPath

import m0
from debian_pakete import (
    ARCH,
    DOCS,
    RELEASE,
    ROOT,
    deb_version,
)

SUITE = "trixie"
KEYFILE = "libsshhs-archive-keyring.gpg"
LEGACY_SDK_RELEASES = {"0.11.0-dev.4", "0.12.0-beta.1", "0.12.0-beta.2", "0.12.0-beta.3"}


def sdk_archive_member(relative, release):
    """Keep member names of published SDKs stable when repacking their verified bytes."""
    relative = PurePosixPath(relative)
    if release in LEGACY_SDK_RELEASES:
        first, *rest = relative.parts
        first = {"examples": "beispiel", "licenses": "lizenzen"}.get(first, first)
        relative = PurePosixPath(first, *rest)
    return relative.as_posix()


def prepare(repo, valid_days, suite=SUITE):
    if suite not in ("trixie", "trixie-preview"):
        raise ValueError(f"Unknown suite {suite}")
    version = deb_version(m0.source_version())
    packages = [
        (role, f"libsshhs-{role}{suffix}", ARCH, version)
        for role in m0.ROLES
        for suffix in ("", "1", "-dev")
    ] + [("server", "hotstone-testserver", "all", version)]
    pool = "pool/main"
    subdir = Path("preview")
    for folder, name, arch, version in packages:
        file = f"{name}_{version}_{arch}.deb"
        source = ROOT / folder / "packages" / RELEASE / subdir / file
        actual = sp.check_output(
            [
                "dpkg-deb",
                "--show",
                "--showformat",
                "${Package} ${Version} ${Architecture}",
                source,
            ],
            text=True,
        )
        if actual != f"{name} {version} {arch}":
            raise ValueError(f"{file}: unexpected package metadata {actual}")
        dest = repo / pool / name / file
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, dest)
    dist = repo / "dists" / suite
    binary = dist / "main" / f"binary-{ARCH}"
    binary.mkdir(parents=True)
    index = sp.check_output(["apt-ftparchive", "packages", pool], cwd=repo)
    (binary / "Packages").write_bytes(index)
    (binary / "Packages.gz").write_bytes(gzip.compress(index, mtime=0))
    settings = {
        "Origin": "libsshHS",
        "Label": "HotStone Testpakete",
        "Suite": suite,
        "Codename": suite,
        "Architectures": ARCH,
        "Components": "main",
        "Acquire-By-Hash": "yes",
        **({"NotAutomatic": "yes"} if suite == "trixie-preview" else {}),
        # Seconds. Becomes Valid-Until, which bounds how long a captured index can be replayed.
        "ValidTime": valid_days * 86400,
    }
    opts = [
        item
        for k, v in settings.items()
        for item in ("-o", f"APT::FTPArchive::Release::{k}={v}")
    ]
    release = sp.check_output(["apt-ftparchive", *opts, "release", "."], cwd=dist)
    if b"\nValid-Until: " not in release:
        raise RuntimeError("apt-ftparchive did not write Valid-Until")
    (dist / "Release").write_bytes(release)
    for index_file in (binary / "Packages", binary / "Packages.gz"):
        data = index_file.read_bytes()
        for algorithm in ("sha256", "sha512"):
            hashed = (
                binary
                / "by-hash"
                / algorithm.upper()
                / hashlib.new(algorithm, data).hexdigest()
            )
            hashed.parent.mkdir(parents=True, exist_ok=True)
            hashed.write_bytes(data)
    return dist


def sdk_manifest(repo):
    release = m0.source_version()
    dst = repo / "sdk" / release
    dst.mkdir(parents=True)
    lines = []
    for role, folder in m0.ROLES.items():
        for platform in ("linux-x64", "windows-x64"):
            root = folder / "packages" / m0.sdk_milestone(release) / platform
            header = root / "include/libsshHS.h"
            if header.read_bytes() != (ROOT / "include/libsshHS.h").read_bytes():
                raise ValueError(f"{root}: header does not match the release")
            archive = dst / f"libsshhs-{role}-{release}-{platform}.zip"
            members = sorted((sdk_archive_member(p.relative_to(root).as_posix(), release), p)
                             for p in root.rglob("*") if p.is_file())
            executable_names = {sdk_archive_member("examples/" + name, release)
                                for name in ("client", "server", "hotstone-testserver.py")}
            with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as z:
                for member, path in members:
                    info = zipfile.ZipInfo(member, (1980, 1, 1, 0, 0, 0))
                    info.create_system = 3
                    executable = platform == "linux-x64" and member in executable_names
                    info.external_attr = (0o100755 if executable else 0o100644) << 16
                    info.compress_type = zipfile.ZIP_DEFLATED
                    z.writestr(info, path.read_bytes())
            lines.append(f"{hashlib.sha256(archive.read_bytes()).hexdigest()}  {archive.name}\n")
    manifest = dst / "SHA256SUMS"
    manifest.write_text("".join(lines), encoding="ascii", newline="\n")
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--signer", required=True, help="full GnuPG signing key fingerprint"
    )
    parser.add_argument(
        "--passphrase-stdin",
        action="store_true",
        help="read the signing passphrase from stdin instead of pinentry",
    )
    parser.add_argument(
        "--valid-days",
        type=int,
        default=30,
        help="days until clients reject this index (1 to 365, default 30)",
    )
    args = parser.parse_args()
    if not 1 <= args.valid_days <= 365:
        parser.error("--valid-days accepts 1 to 365")
    if not re.fullmatch(r"[a-fA-F0-9]{40}|[a-fA-F0-9]{64}", args.signer):
        parser.error("Use a full key fingerprint")
    secret = (
        sys.stdin.buffer.readline().rstrip(b"\r\n") + b"\n"
        if args.passphrase_stdin
        else None
    )
    with tempfile.TemporaryDirectory() as work:
        repo = Path(work) / "debian"
        suites = [prepare(repo, args.valid_days, suite) for suite in (SUITE, "trixie-preview")]
        manifest = sdk_manifest(repo)
        gpg = [
            "gpg",
            "--batch",
            "--yes",
            "--local-user",
            args.signer + "!",
            "--digest-algo",
            "SHA256",
        ]
        if args.passphrase_stdin:
            gpg.extend(["--pinentry-mode", "loopback", "--passphrase-fd", "0"])
        for dist in suites:
            for operation, filename in (("--clearsign", "InRelease"), ("--detach-sign", "Release.gpg")):
                sp.run([*gpg, "--output", dist / filename, operation, dist / "Release"],
                       input=secret, check=True)
        signature = manifest.with_suffix(".sig")
        sp.run([*gpg, "--output", signature, "--detach-sign", manifest], input=secret, check=True)
        public = sp.check_output(
            [
                "gpg",
                "--batch",
                "--export-options",
                "export-minimal",
                "--export",
                args.signer,
            ]
        )
        if not public:
            raise RuntimeError("The signing key was not exported")
        (repo / KEYFILE).write_bytes(public)
        verify = ["gpgv", "--keyring", repo / KEYFILE]
        for dist in suites:
            sp.run([*verify, dist / "InRelease"], check=True)
            sp.run([*verify, dist / "Release.gpg", dist / "Release"], check=True)
        sp.run([*verify, signature, manifest], check=True)
        output = DOCS / f"libsshHS-{m0.source_version()}-APT-Upload.zip"
        with tempfile.TemporaryDirectory(dir=DOCS) as tmp:
            archive = Path(tmp) / output.name
            with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as z:
                for p in sorted(repo.rglob("*")):
                    if p.is_file():
                        z.write(p, p.relative_to(repo).as_posix())
            os.replace(archive, output)
        print(f"Key SHA256 {hashlib.sha256(public).hexdigest()}")
        print(f"APT upload ZIP {output}")
        print(f"Valid for {args.valid_days} days. Sign and upload again before that.")


if __name__ == "__main__":
    main()
