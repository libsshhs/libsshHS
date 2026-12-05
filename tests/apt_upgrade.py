"""Install the previous signed trixie packages, then upgrade a disposable Debian 13 rootfs."""

import argparse
import hashlib
import os
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path

from apt_upload import KEY_SHA256, apt


def extract_feed(archive, target):
    with zipfile.ZipFile(archive) as contents:
        for item in contents.infolist():
            path = Path(item.filename)
            if path.is_absolute() or ".." in path.parts:
                raise ValueError(f"Unexpected archive path {path}")
            if path.parts[0] in ("dists", "pool", apt.KEYFILE):
                contents.extract(item, target)
    if hashlib.sha256((target / apt.KEYFILE).read_bytes()).hexdigest() != KEY_SHA256:
        raise ValueError("Unexpected archive key")


def upgrade(template):
    template = template.resolve(strict=True)
    if template == Path("/") or not (template / "etc/debian_version").read_text().startswith("13."):
        raise ValueError("Supply the path to a separate Debian 13 rootfs")
    release = apt.m0.source_version()
    old = apt.DOCS / "hotstone-apt-trixie-amd64.zip"
    new = apt.DOCS / f"libsshHS-{release}-APT-Upload.zip"
    packages = ("libsshhs-client", "libsshhs-server", "hotstone-testserver")
    all_names = (*packages, "libsshhs-client1", "libsshhs-server1", "libsshhs-client-dev", "libsshhs-server-dev")
    with tempfile.TemporaryDirectory(prefix="libsshhs-upgrade-") as scratch:
        root = Path(scratch) / "root"
        subprocess.run(["cp", "-ax", "--reflink=auto", template, root], check=True)
        feed = root / "tmp/libsshhs-audit-feed"
        feed.mkdir()
        extract_feed(old, feed / "before")
        extract_feed(new, feed / "after")
        public = feed / "current"
        public.symlink_to("before", target_is_directory=True)
        internal = "/tmp/libsshhs-audit-feed"
        shutil.copyfile(feed / "before" / apt.KEYFILE, feed / "key.gpg")
        (feed / "source.list").write_text(
            f"deb [arch=amd64 signed-by={internal}/key.gpg] file:{internal}/current trixie main\n"
        )
        (feed / "lists/partial").mkdir(parents=True)
        opt = ["-o", f"Dir::Etc::sourcelist={internal}/source.list", "-o", "Dir::Etc::sourceparts=-",
               "-o", f"Dir::State::lists={internal}/lists", "-o", "Dir::Cache::pkgcache=",
               "-o", "Dir::Cache::srcpkgcache=", "-o", "Dir::Etc::preferencesparts=-",
               "-o", "Dir::Etc::preferences=/dev/null", "-o", "APT::Color=0"]

        def run(*cmd, check=True):
            env = dict(os.environ, LC_ALL="C", DEBIAN_FRONTEND="noninteractive")
            proc = subprocess.run(["chroot", root, *cmd], capture_output=True, text=True, env=env, timeout=100, check=False)
            if check and proc.returncode:
                raise RuntimeError(proc.stdout + proc.stderr)
            return proc

        def installed(names, version):
            result = run("dpkg-query", "-W", "-f=${Package} ${Version} ${db:Status-Status}\\n", *names)
            assert set(result.stdout.splitlines()) == {f"{n} {version} installed" for n in names}, result.stdout
            print(result.stdout.strip(), flush=True)

        print("Debian " + (root / "etc/debian_version").read_text().strip(), flush=True)
        run("apt-get", *opt, "update")
        run("apt-get", *opt, "-y", "--no-remove", "install", *packages)
        installed(packages, "0.8.0-1")
        public.unlink()
        public.symlink_to("after", target_is_directory=True)
        current = run("apt-get", *opt, "update", check=False)
        if current.returncode:
            print(current.stderr.strip(), flush=True)
            run("apt-get", *opt, "-o", "Acquire::AllowReleaseInfoChange::DefaultPin=true", "update")
        version = apt.deb_version(release)
        for name in all_names:
            policy = run("apt-cache", *opt, "policy", name).stdout
            assert f"Candidate: {version}" in policy, policy
        run("apt-get", *opt, "-y", "--no-remove", "install", *packages)
        installed(all_names, version)
        verified = run("dpkg", "--verify", *all_names)
        assert not verified.stdout.strip(), verified.stdout
        for role in ("client", "server"):
            query = (f"import ctypes; lib = ctypes.CDLL('libsshhs_{role}.so.1'); "
                     f"version = lib.libsshHS_{role}_version; version.restype = ctypes.c_char_p; "
                     "print(version().decode('ascii'))")
            assert run("python3", "-I", "-c", query).stdout.strip() == release
        run("hotstone-testserver", "--help")
        print("trixie upgrade completed with all seven installed packages.", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rootfs", type=Path, required=True, help="Debian 13 rootfs with the system dependencies")
    upgrade(parser.parse_args().rootfs)
