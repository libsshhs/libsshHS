"""Compile Windows C/C++ sanitizer probes with Clang and link the native MSVC runtime."""

import os
import shutil
import subprocess
from functools import lru_cache
from pathlib import Path


def compiler():
    return os.environ.get("LIBSSHHS_WINDOWS_CLANG") or shutil.which("clang.exe")


def wsl():
    distro = os.environ.get("LIBSSHHS_CLANG_WSL_DISTRO")
    # Keep temporary Windows SDK directories free for immediate cleanup.
    return ["wsl.exe", *(["-d", distro] if distro else []), "--cd", "/", "--exec"]


@lru_cache(maxsize=256)
def wsl_path(path):
    return subprocess.check_output([*wsl(), "wslpath", "-a", "-u", str(path.resolve())],
                                   text=True, encoding="utf-8").strip()


def commands(clang, source, output, includes, libraries, case=None):
    cross = clang.startswith("/")
    path = wsl_path if cross else str
    obj = output.with_suffix(".obj")
    compile_cmd = [*(wsl() if cross else []), clang, "--target=x86_64-pc-windows-msvc",
                   "-fms-runtime-lib=dll", "-O2", "-Wall", "-Wextra", "-Werror",
                   "-fstack-protector-strong", "-fno-omit-frame-pointer",
                   "-fsanitize=address,undefined", "-fsanitize-trap=undefined",
                   "-fno-sanitize-recover=all"]
    # Match the headers of the active Developer Shell when compiling from WSL.
    version = os.environ.get("VCToolsVersion", "").split(".")
    if len(version) >= 2 and version[0] == "14" and version[1].isdigit():
        compile_cmd.append("-fms-compatibility-version=19." + version[1])
    if source.suffix == ".cpp":
        compile_cmd.extend(["-std=c++20", "-fexceptions", "-fcxx-exceptions"])
    else:
        compile_cmd.append("-std=c11")
    for folder in filter(None, os.environ["INCLUDE"].split(os.pathsep)):
        compile_cmd.extend(["-isystem", path(Path(folder))])
    for folder in includes:
        compile_cmd.extend(["-I", path(folder)])
    if case is not None:
        compile_cmd.extend([f"-DHS_CORPUS={case}", "-fsanitize-coverage=inline-8bit-counters,pc-table"])
    compile_cmd.extend(["-c", path(source), "-o", path(obj)])
    # Undefined behavior traps inline. AddressSanitizer uses the MSVC dynamic CRT.
    link_cmd = ["link", "/nologo", "/INCREMENTAL:NO", "/GUARD:CF", "/SUBSYSTEM:CONSOLE",
                obj, "/OUT:" + str(output), *libraries, "clang_rt.asan_dynamic-x86_64.lib",
                "/wholearchive:clang_rt.asan_dynamic_runtime_thunk-x86_64.lib"]
    return compile_cmd, link_cmd
