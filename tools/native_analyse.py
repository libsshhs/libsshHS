"""Check first-party C11 and C++20 translation units in the Linux SDK build."""

import os
import shutil
import subprocess
import sys
import sysconfig
from pathlib import Path

from m0 import ROLES, ROOT


def main():
    if not sys.platform.startswith("linux"):
        sys.exit("Run the native analysis on the Linux build host.")
    tidy = shutil.which(os.environ.get("CLANG_TIDY", "clang-tidy"))
    cppcheck = shutil.which(os.environ.get("CPPCHECK", "cppcheck"))
    if not tidy or not cppcheck:
        sys.exit("Install clang-tidy and cppcheck, or set CLANG_TIDY and CPPCHECK to their paths.")

    folders = [ROOT / "core", ROOT / "tests"]
    for role in ROLES.values():
        folders.extend([role / "examples", role / "comparison"])
    windows_only = {"windows_auth_consumer.c"}  # needs windows.h
    sources = sorted(p.relative_to(ROOT) for d in folders for p in d.iterdir()
                     if p.suffix in (".c", ".cpp") and p.name not in windows_only)
    corpus = Path("tests/sanitizers/driver.cpp")
    openssl = os.environ.get("OPENSSL_INCLUDE_DIR")
    if not openssl and os.environ.get("OPENSSL_DIR"):
        openssl = str(Path(os.environ["OPENSSL_DIR"]) / "include")
    headers = [Path(openssl)] if openssl else []
    if openssl and (multiarch := sysconfig.get_config_var("MULTIARCH")):
        arch_headers = Path(openssl) / multiarch
        if arch_headers.is_dir():
            headers.append(arch_headers)

    checks = "-*,clang-analyzer-*,bugprone-*,cert-*,cppcoreguidelines-*"
    fatal = "clang-analyzer-core.*,clang-analyzer-unix.*,clang-analyzer-cplusplus.*,bugprone-*,cert-err34-c,cppcoreguidelines-narrowing-conversions"
    defines = ["-D_POSIX_C_SOURCE=200809L", "-U_WIN32", "-Iinclude"]
    ok = True
    for tool in (tidy, cppcheck):
        subprocess.run([tool, "--version"], check=True)
    for suffix, language, standard in ((".c", "c", "c11"), (".cpp", "c++", "c++20")):
        files = [f for f in sources if f.suffix == suffix]
        print(f"Checking {len(files)} {standard} translation units", flush=True)
        flags = [f"-std={standard}", "-Wall", "-Wextra", "-Werror", *defines]
        for directory in headers:
            flags.extend(["-isystem", str(directory)])
        units = [(source, []) for source in files]
        if suffix == ".cpp":
            units += [(corpus, [f"-DHS_CORPUS={n}"]) for n in (63, 64, 65)]
        for source, variant in units:
            command = [tidy, "--quiet", f"--checks={checks}", f"--warnings-as-errors={fatal}",
                       "--header-filter=.*", str(source), "--", *flags, *variant]
            if subprocess.run(command, cwd=ROOT, check=False).returncode:
                ok = False
        command = [cppcheck, "--quiet", "--enable=warning,performance,portability", "--error-exitcode=1",
                   # The normal level reports skipped branches as a finding since Debian 13's version.
                   "--check-level=exhaustive",
                   "--template=gcc", "--platform=unix64", f"--language={language}", f"--std={standard}",
                   *defines, *(f"-I{p}" for p in headers), *files]
        if subprocess.run(command, cwd=ROOT, check=False).returncode:
            ok = False
        if suffix == ".cpp":
            for case in (63, 64, 65):
                result = subprocess.run([*command[:-len(files)], f"-DHS_CORPUS={case}", corpus],
                                        cwd=ROOT, check=False)
                ok = ok and result.returncode == 0
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
