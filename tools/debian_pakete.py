"""Build co-installable Debian 13 amd64 packages from the tested role SDKs."""

import argparse
import gzip
import hashlib
import io
import os
import shutil
import subprocess
import tarfile
import tempfile
from email.utils import formatdate
from pathlib import Path

import m0

ROOT = Path(__file__).resolve().parents[1]
VERSION = "0.8.0-1"
TESTSERVER_VERSION = VERSION
ARCH = "amd64"
RELEASE = "debian-13-amd64"
BUNDLE = "hotstone-" + TESTSERVER_VERSION + "-" + RELEASE
DOCS = ROOT / "docs" / RELEASE
MULTIARCH = "x86_64-linux-gnu"
DEPENDS = "libc6 (>= 2.34), libgcc-s1, libssl3t64 (>= 3.0.0)"


def copy(source, destination, mode=0o644):
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, destination)
    destination.chmod(mode)


def deb(stage, name, depends, description, dest, arch, version, sdk):
    docs = stage / "usr/share/doc" / name
    copy(sdk / "LICENSE", docs / "copyright")
    meta = stage / "DEBIAN"
    meta.mkdir()
    (meta / "control").write_text(
        f"Package: {name}\nVersion: {version}\nArchitecture: {arch}\n"
        "Maintainer: libsshHS contributors <info@libsshhs.org>\n"
        "Priority: optional\n"
        f"Section: {'net' if name == 'hotstone-testserver' else 'libs'}\n"
        f"Depends: {depends}\nDescription: {description}\n",
        encoding="utf-8",
    )
    dest.mkdir(parents=True, exist_ok=True)
    output = dest / f"{name}_{version}_{arch}.deb"
    with tempfile.TemporaryDirectory(dir=dest) as scratch:
        tmp = Path(scratch) / output.name
        subprocess.run(
            [
                "dpkg-deb",
                "--root-owner-group",
                "--uniform-compression",
                "-Zxz",
                "--build",
                stage,
                tmp,
            ],
            check=True,
        )
        if output.exists():
            if tmp.read_bytes() != output.read_bytes():
                raise ValueError(f"{output.name} changed; increment the package revision")
        else:
            os.replace(tmp, output)
    return output


def deb_version(version, revision=None):
    """A prerelease such as 1.2.0-rc.1 has to sort before 1.2.0."""
    if revision is None:
        revision = {"0.10.0-rc.3": 2, "0.10.0-rc.4": 2}.get(version, 1)
    return f"{version.replace('-', '~')}-{revision}"


SUMMARY = {
    "client": "SSH-2 client library with a C interface",
    "server": "SSH-2 server library with a C interface",
}
ABOUT = (
    " HotStone (libsshHS) is an embeddable SSH-2 implementation. The application",
    " owns the transport, the private keys and the event loop.",
)


def control(stage, name, version, arch, depends, summary, about, section, extra=()):
    meta = stage / "DEBIAN"
    meta.mkdir(parents=True)
    size = sum(p.stat().st_size for p in stage.rglob("*") if p.is_file() and not p.is_symlink())
    (meta / "control").write_text(
        "\n".join([
            f"Package: {name}", "Source: libsshhs", f"Version: {version}", f"Architecture: {arch}",
            "Maintainer: libsshHS contributors <info@libsshhs.org>", f"Installed-Size: {(size + 1023) // 1024}",
            f"Depends: {depends}", f"Section: {section}", "Priority: optional", *extra,
            "Homepage: https://libsshhs.org/", f"Description: {summary}", *about,
        ]) + "\n", encoding="utf-8", newline="\n")
    return meta


def documents(stage, name, version, source="libsshhs"):
    docs = stage / "usr/share/doc" / name
    copy(ROOT / "LICENSE", docs / "copyright")
    # dpkg policy requires this file. The date follows SOURCE_DATE_EPOCH.
    date = formatdate(int(os.environ["SOURCE_DATE_EPOCH"]), usegmt=True).replace("GMT", "+0000")
    text = (f"{source} ({version}) unstable; urgency=medium\n\n  * Binary package of this upstream version.\n\n"
            f" -- libsshHS contributors <info@libsshhs.org>  {date}\n")
    (docs / "changelog.Debian.gz").write_bytes(gzip.compress(text.encode(), 9, mtime=0))
    (docs / "changelog.Debian.gz").chmod(0o644)
    return docs


def manual(stage, command):
    """Install docs/man/COMMAND.1 compressed and without a build timestamp."""
    page = stage / "usr/share/man/man1" / f"{command}.1.gz"
    page.parent.mkdir(parents=True, exist_ok=True)
    text = (ROOT / "docs/man" / f"{command}.1").read_text(encoding="utf-8")
    page.write_bytes(gzip.compress(text.encode("utf-8"), 9, mtime=0))
    page.chmod(0o644)


def pack(stage, name, version, arch, dest):
    dest.mkdir(parents=True, exist_ok=True)
    output = dest / f"{name}_{version}_{arch}.deb"
    with tempfile.TemporaryDirectory(dir=dest) as scratch:
        tmp = Path(scratch) / output.name
        subprocess.run(["dpkg-deb", "--root-owner-group", "--uniform-compression", "-Zxz", "--build", stage, tmp],
                       check=True)
        if output.exists():
            if tmp.read_bytes() != output.read_bytes():
                raise ValueError(f"{output.name} changed; increment the package revision")
        else:
            os.replace(tmp, output)
    return output


def linux_sdk(sdk_root, role, release):
    packages = sdk_root / role / "packages"
    if not packages.is_dir():
        legacy = {"client": "Client Bibiliothek", "server": "Server Bibliothek"}[role]
        previous = sdk_root / legacy / "paket"
        if previous.is_dir():
            packages = previous
    return packages / m0.sdk_milestone(release) / "linux-x64"


def soname_packages(sdk_root, output):
    """Runtime, development and test listener packages named after the ABI (soname 1)."""
    release = m0.source_version()
    version = deb_version(release)
    results = []
    with tempfile.TemporaryDirectory() as work:
        for role in ("client", "server"):
            sdk = linux_sdk(sdk_root, role, release)
            examples = m0.sdk_subdir(sdk, "examples")
            licenses = m0.sdk_subdir(sdk, "licenses")
            base, soname = f"libsshhs-{role}", f"libsshhs_{role}.so.1"
            stage = Path(work) / (base + "1")
            lib = stage / "usr/lib" / MULTIARCH
            copy(sdk / "lib" / soname, lib / soname)
            subprocess.run(["strip", "--strip-unneeded", lib / soname], check=True)
            actual = subprocess.check_output(["objdump", "-p", lib / soname], text=True)
            if f"SONAME               {soname}" not in actual:
                raise ValueError(f"{soname}: unexpected SONAME")
            docs = documents(stage, base + "1", version)
            for notice in sorted(licenses.rglob("*")):
                if notice.is_file():
                    copy(notice, docs / "third-party" / notice.relative_to(licenses))
            meta = control(stage, base + "1", version, ARCH, DEPENDS, SUMMARY[role],
                           (*ABOUT, " .", " This package contains the shared library."), "libs",
                           ("Multi-Arch: same",))
            (meta / "shlibs").write_text(f"libsshhs_{role} 1 {base}1 (>= {version})\n", newline="\n")
            (meta / "triggers").write_text("activate-noawait ldconfig\n", newline="\n")
            md5sums(stage)
            results.append(pack(stage, base + "1", version, ARCH, output))

            stage = Path(work) / (base + "-dev")
            lib = stage / "usr/lib" / MULTIARCH
            lib.mkdir(parents=True)
            (lib / f"libsshhs_{role}.so").symlink_to(soname)
            copy(sdk / "include/libsshHS.h", stage / "usr/include/libsshhs" / role / "libsshHS.h")
            config = lib / "pkgconfig" / (base + ".pc")
            config.parent.mkdir()
            config.write_text(
                f"prefix=/usr\nlibdir=${{prefix}}/lib/{MULTIARCH}\nincludedir=${{prefix}}/include/libsshhs/{role}\n\n"
                f"Name: {base}\nDescription: HotStone {SUMMARY[role]}\nVersion: {release}\n"
                f"Libs: -L${{libdir}} -lsshhs_{role}\nCflags: -I${{includedir}}\n", newline="\n")
            config.chmod(0o644)
            docs = documents(stage, base + "-dev", version)
            for name in ("hotstone-sk-client.py", "exec.c") if role == "client" else ():
                copy(examples / name, docs / "examples" / name)
            session_example = examples / "hotstone-session.py"
            if role == "client" and (examples / "hotstone-forward.py").is_file():
                for name in ("hotstone-forward.py", "forward_endpoints.py", "agent_protocol.py"):
                    copy(examples / name, docs / "examples" / name)
            if role == "client" and session_example.is_file():
                copy(session_example, docs / "examples" / session_example.name)
                if (examples / "hotstone_console.py").is_file():
                    for name in ("hotstone_console.py", "login_keys.py", "login_banner.txt"):
                        copy(examples / name, docs / "examples" / name)
            control(stage, base + "-dev", version, ARCH, f"{base}1 (= {version})", SUMMARY[role] + " (development)",
                    (*ABOUT, " .", " This package contains the C header, the linker name and pkg-config data."),
                    "libdevel", ("Multi-Arch: same", f"Breaks: {base} (<< {version})",
                                  f"Replaces: {base} (<< {version})"))
            md5sums(stage)
            results.append(pack(stage, base + "-dev", version, ARCH, output))
            # Keep the original apt-get install names and hand ownership to -dev.
            stage = Path(work) / (base + "-transition")
            documents(stage, base, version)
            control(stage, base, version, ARCH, f"{base}-dev (= {version})",
                    SUMMARY[role] + " (transitional package)",
                    (" Upgrades older combined runtime and development installations.",), "oldlibs",
                    ("Multi-Arch: same",))
            md5sums(stage)
            results.append(pack(stage, base, version, ARCH, output))
        server_examples = m0.sdk_subdir(linux_sdk(sdk_root, "server", release), "examples")
        stage = Path(work) / "testserver"
        copy(server_examples / "hotstone-testserver.py", stage / "usr/bin/hotstone-testserver", 0o755)
        for name in ("sftp_root.py", "forward_endpoints.py"):
            adapter = server_examples / name
            if adapter.is_file():
                copy(adapter, stage / "usr/lib/hotstone-testserver" / name, 0o644)
        documents(stage, "hotstone-testserver", version)
        manual(stage, "hotstone-testserver")
        control(stage, "hotstone-testserver", version, "all",
                f"libsshhs-server1 (= {version}), python3:any, python3-cryptography",
                "One-command HotStone SSH test listener",
                (" A foreground SSH server for one authorized key and fixed test commands.",
                 " It is meant for interoperability tests of the HotStone libraries."), "net")
        md5sums(stage)
        results.append(pack(stage, "hotstone-testserver", version, "all", output))
    return results


def md5sums(stage):
    files = sorted(p for p in stage.rglob("*") if p.is_file() and not p.is_symlink() and "DEBIAN" not in p.parts)
    text = "".join(f"{hashlib.md5(p.read_bytes(), usedforsecurity=False).hexdigest()}  "
                   f"{p.relative_to(stage).as_posix()}\n" for p in files)
    (stage / "DEBIAN/md5sums").write_text(text, newline="\n")


def build_role(work, role, sdk_version, deb_version, *, preview=False, milestone="m3"):
    name = "libsshhs-" + role
    sdk = ROOT / role / "packages" / milestone / sdk_version / "linux-x64"
    target = ROOT / role / "packages" / RELEASE
    stage = Path(work) / name
    copy(sdk / "lib" / f"libsshhs_{role}.so",
         stage / "usr/lib" / MULTIARCH / f"libsshhs_{role}.so")
    copy(sdk / "include/libsshHS.h", stage / "usr/include/libsshhs" / role / "libsshHS.h")
    docs = stage / "usr/share/doc" / name
    for notice in sorted((sdk / "licenses").rglob("*")):
        if notice.is_file():
            copy(notice, docs / "licenses" / notice.relative_to(sdk / "licenses"))
    example = sdk / "examples/hotstone-sk-client.py"
    if role == "client" and example.is_file():
        copy(example, docs / "examples" / example.name)
    if preview:
        target = target / "preview"
    return deb(stage, name, DEPENDS, f"HotStone SSH {role} library and C header",
               target, ARCH, deb_version, sdk)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--client-preview", action="store_true", help="build the P51 client preview only")
    mode.add_argument("--server-preview", action="store_true", help="build the P52 server and listener preview")
    mode.add_argument("--parallel-preview", action="store_true", help="build both P53 roles and the listener")
    mode.add_argument("--soname", action="store_true",
                      help="build the ABI-named runtime and -dev packages of the version in Cargo.toml")
    parser.add_argument("--sdk-root", type=Path, default=ROOT, help="with --soname: tree that holds the role SDKs")
    parser.add_argument("--output", type=Path, help="with --soname: destination (default: each role's preview folder)")
    args = parser.parse_args()
    os.umask(0o022)
    # A stable timestamp makes rebuilding the local delivery archive reproducible.
    os.environ.setdefault("SOURCE_DATE_EPOCH", "1796083200")
    if args.soname:
        with tempfile.TemporaryDirectory() as work:
            for path in soname_packages(args.sdk_root.resolve(), Path(work)):
                folder = "client" if path.name.startswith("libsshhs-client") else "server"
                dest = args.output or ROOT / folder / "packages" / RELEASE / "preview"
                dest.mkdir(parents=True, exist_ok=True)
                output = dest / path.name
                if output.is_file() and output.read_bytes() != path.read_bytes():
                    raise ValueError(f"{path.name} changed; increment the package revision")
                if not output.exists():
                    with tempfile.TemporaryDirectory(dir=dest) as scratch:
                        staged = Path(scratch) / path.name
                        shutil.copyfile(path, staged)
                        os.replace(staged, output)
                print(output)
        return
    # The other modes rebuild delivered archives. Their versions and layout are frozen.
    artifacts = []
    with tempfile.TemporaryDirectory() as work:
        if args.client_preview:
            print(build_role(work, "client", "0.9.0-rc.1", "0.9.0~rc.1-1", preview=True))
            return
        milestone, sdk_version, version = "m3", "0.8.0", VERSION
        preview = args.server_preview or args.parallel_preview
        if args.server_preview:
            sdk_version, version = "0.9.0-rc.2", "0.9.0~rc.2-1"
        elif args.parallel_preview:
            sdk_version = "0.10.0-rc.1"
            milestone = m0.sdk_milestone(sdk_version).split("/")[0]
            version = deb_version(sdk_version)
        if not args.server_preview:
            artifacts.append(build_role(work, "client", sdk_version, version,
                                        preview=preview, milestone=milestone))
        artifacts.append(build_role(work, "server", sdk_version, version,
                                    preview=preview, milestone=milestone))
        server = ROOT / "server/packages"
        driver = server / milestone / sdk_version / "hotstone-testserver.py"
        target = server / RELEASE
        if preview:
            driver = driver.parent / "linux-x64/examples" / driver.name
            target = target / "preview"
        stage = Path(work) / "testserver"
        copy(
            driver,
            stage / "usr/bin/hotstone-testserver",
            0o755,
        )
        artifacts.append(
            deb(
                stage,
                "hotstone-testserver",
                f"libsshhs-server (= {version}), python3, python3-cryptography",
                "One-command HotStone SSH test listener",
                target,
                "all",
                version,
                server / milestone / sdk_version / "linux-x64",
            )
        )
    if preview:
        for path in artifacts:
            print(path)
        return
    DOCS.mkdir(exist_ok=True, parents=True)
    files = {p.name: p.read_bytes() for p in artifacts}
    archive = DOCS / (BUNDLE + ".tar.gz")
    guide = (DOCS / "Anleitung.md").read_bytes()
    if archive.exists():
        # A delivered archive keeps the guide it was delivered with.
        with tarfile.open(archive) as tar:
            guide = tar.extractfile(BUNDLE + "/Anleitung.md").read()
    files["Anleitung.md"] = guide
    files["SHA256SUMS"] = "".join(
        hashlib.sha256(b).hexdigest() + "  " + n + "\n"
        for n, b in sorted(files.items())
    ).encode()
    with tempfile.TemporaryDirectory(dir=DOCS) as tmp:
        path = Path(tmp) / archive.name
        with (
            path.open("wb") as fd,
            gzip.GzipFile(fileobj=fd, filename="", mode="wb", mtime=0) as gz,
            tarfile.open(fileobj=gz, mode="w") as tar,
        ):
            for n, b in sorted(files.items()):
                entry = tarfile.TarInfo(BUNDLE + "/" + n)
                entry.size = len(b)
                entry.mode = 0o644
                tar.addfile(entry, io.BytesIO(b))
        os.replace(path, archive)
    print(hashlib.sha256(archive.read_bytes()).hexdigest(), archive.name)


if __name__ == "__main__":
    main()
