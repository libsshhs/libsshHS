"""Bundle the tested native SDKs and all seven Debian packages for local beta delivery."""
import hashlib
import os
import tempfile
import zipfile
from pathlib import Path

import m0
from apt_quelle import sdk_manifest
from debian_pakete import DOCS, ROOT, soname_packages


def audit_sources(work, version):
    """Freeze the files that implement the ABI, the build and its local tests."""
    roots = [ROOT / "include", ROOT / "core", ROOT / "tests", ROOT/"tools"]
    files = {ROOT/n for n in ("Cargo.toml","Cargo.lock","LICENSE")}
    for crate in m0.ROLES.values():
        files.update((crate/"Cargo.toml",crate/"build.rs"))
        roots.extend(crate/n for n in ("src","examples","comparison"))
    suffixes = {".rs",".c",".h",".cpp",".toml",".py",".sh",".ps1"}
    for folder in roots:
        files.update(p for p in folder.rglob("*") if p.is_file() and p.suffix in suffixes)
    files.update((ROOT/"core/tests").glob("*.txt"))
    files.update(p for p in (ROOT/"docs/licenses").rglob("*") if p.is_file())
    files = {path for path in files if path.name.casefold() != "anforderungen.txt"}
    parent = work/"sources"
    parent.mkdir()
    archive = parent/f"libsshHS-{version}-Pruefquellen.zip"
    entries = [(p.relative_to(ROOT).as_posix(),p.read_bytes()) for p in sorted(files)]
    sums = "".join(f"{hashlib.sha256(data).hexdigest()}  {name}\n" for name,data in entries)
    with zipfile.ZipFile(archive,"w") as out:
        for name,data in [*entries,("SHA256SUMS",sums.encode("utf-8"))]:
            info = zipfile.ZipInfo(name,(1980,1,1,0,0,0))
            info.create_system = 3
            info.external_attr = (0o100755 if name.endswith(".sh") else 0o100644) << 16
            out.writestr(info,data,compress_type=zipfile.ZIP_DEFLATED)
    return archive


def main():
    version = m0.source_version()
    os.umask(0o022)
    os.environ.setdefault("SOURCE_DATE_EPOCH", "1796083200")
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        debs = work / "packages"
        debs.mkdir()
        packages = sorted(soname_packages(ROOT, debs))
        assert len(packages) == 7
        sums = "".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n" for p in packages)
        (debs/"SHA256SUMS").write_text(sums, encoding="ascii", newline="\n")
        delivery = work / "debian"
        delivery.mkdir()
        archive = delivery / f"libsshHS-{version}-Debian-13-amd64.zip"
        with zipfile.ZipFile(archive, "w") as out:
            for path in [*packages, debs/"SHA256SUMS"]:
                info = zipfile.ZipInfo(path.name, (1980,1,1,0,0,0))
                info.create_system = 3
                info.external_attr = 0o100644 << 16
                out.writestr(info, path.read_bytes())
        manifest = sdk_manifest(work)
        sources = audit_sources(work, version)
        with zipfile.ZipFile(archive) as check:
            assert check.testzip() is None
        m0.publish(manifest.parent, ROOT/"output/sdk"/version)
        m0.publish(delivery, DOCS)
        m0.publish(sources.parent, ROOT/"output"/"verification"/version)
        print(sources.name, hashlib.sha256(sources.read_bytes()).hexdigest())
        print(archive.name, hashlib.sha256(archive.read_bytes()).hexdigest())
        print(manifest.read_text(), end="")


if __name__ == "__main__":
    main()
