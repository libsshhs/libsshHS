"""Build both role SDKs and run M0 probes. Requires Python 3.11+, Rust and a native C/C++ toolchain."""

import argparse
import hashlib
import os
import platform
import shlex
import shutil
import subprocess
import sys
import sysconfig
import tempfile
import tomllib
from pathlib import Path

import windows_sanitizer

ROOT = Path(__file__).resolve().parents[1]
ROLES = {"client": ROOT / "client", "server": ROOT / "server"}
WINDOWS = sys.platform == "win32"
PLATFORM = "windows-x64" if WINDOWS else "linux-x64"


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def source_id():
    files = [ROOT / name for name in ("Cargo.toml", "Cargo.lock", "LICENSE", "include/libsshHS.h",
                                      "tests/einbettung.cpp", "tests/provider.cpp", "tools/m0.py",
                                      "tools/windows_sanitizer.py")]
    files.extend(path for path in (ROOT / "docs/licenses").rglob("*") if path.is_file())
    for crate in [ROOT / "core", *ROLES.values()]:
        files.append(crate / "Cargo.toml")
        for folder in ("src", "tests", "comparison", "examples"):
            files.extend(path for path in (crate / folder).glob("*") if path.is_file())
    digest = hashlib.sha256()
    for path in sorted(files, key=lambda p: p.relative_to(ROOT).as_posix()):
        record = f"{sha256(path)}  {path.relative_to(ROOT).as_posix()}\n"
        digest.update(record.encode("utf-8"))
    return digest.hexdigest()


class Run:
    def __init__(self, directory, log):
        self.directory = directory
        self.log = log

    def note(self, message):
        print(message, flush=True)
        print(message, file=self.log, flush=True)

    def command(self, *args, env=None, timeout=120):
        args = [str(arg) for arg in args]
        display = subprocess.list2cmdline(args) if WINDOWS else shlex.join(args)
        self.note(f"$ {display}")
        result = subprocess.run(args, check=False, cwd=self.directory, env=env, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=timeout)
        if result.stdout:
            data = result.stdout.replace(b"\r\r\n", b"\n").replace(b"\r\n", b"\n")
            try:
                message = data.decode("utf-8")
            except UnicodeDecodeError:
                message = data.decode("oem" if WINDOWS else "utf-8", errors="replace")
            self.note(message.rstrip())
        result.check_returncode()


def shared_name(role):
    return f"sshhs_{role}.dll" if WINDOWS else f"libsshhs_{role}.so"


def source_version():
    """The release version. Cargo.toml is its only source."""
    manifest = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
    return tomllib.loads(manifest)["workspace"]["package"]["version"]


def sdk_milestone(version):
    """The folder below build/ and packages/ that holds the SDKs of a release."""
    first = {"0.2.0": "m1", "0.3.0": "m2", "0.4.0": "m3"}
    if version in first:
        return first[version]
    major, minor = (int(part) for part in version.split(".")[:2])
    milestone = "m3" if (major, minor) < (0, 10) else "m4" if (major, minor) < (0, 12) else "m5"
    return f"{milestone}/{version}"


def sdk_subdir(sdk, name):
    """Find examples or license notices in a current or previously delivered SDK."""
    directory = sdk / name
    legacy = sdk / {"examples": "beispiel", "licenses": "lizenzen"}[name]
    return legacy if not directory.is_dir() and legacy.is_dir() else directory


def install_library(role, source, sdk):
    """Install a shared library, on Linux also under the soname that its consumers load."""
    folder = sdk / ("bin" if WINDOWS else "lib")
    shutil.copy2(source, folder / shared_name(role))
    if not WINDOWS:
        shutil.copy2(source, folder / (shared_name(role) + ".1"))


def install_files(base):
    for folder in ("include", "lib"):
        (base / folder).mkdir(parents=True, exist_ok=True)
    if WINDOWS:
        (base / "bin").mkdir(exist_ok=True)
    shutil.copyfile(ROOT / "include/libsshHS.h", base / "include/libsshHS.h")
    shutil.copyfile(ROOT / "LICENSE", base / "LICENSE")


def compile_native(run, source, output, includes, libraries=(), shared=False, sanitize=False):
    cpp = source.suffix == ".cpp"
    if WINDOWS:
        if sanitize and not shared and (clang := windows_sanitizer.compiler()):
            for command in windows_sanitizer.commands(clang, source, output, includes, libraries):
                run.command(*command)
            return
        flags = ["/std:c++20", "/EHsc", "/permissive-"] if cpp else ["/std:c11", "/TC"]
        if sanitize:
            flags.extend(["/fsanitize=address", "/Zi", f"/Fd{output}.pdb"])
        if shared:
            flags.append("/LD")
        link = ["/link", "/INCREMENTAL:NO", "/guard:cf", "/PDBALTPATH:%_PDB%"]
        flags.append("/guard:cf")
        if shared:
            link.append(f"/IMPLIB:{output.parent.parent / 'lib' / (output.stem + '.lib')}")
        run.command("cl", "/nologo", "/W4", "/WX", "/GS", "/O2", "/MD", *flags,
                    *(f"/I{path}" for path in includes), source, f"/Fe{output}",
                    f"/Fo{run.directory / (output.name + '.obj')}", *link, *libraries)
    else:
        compiler = os.environ.get("CXX" if cpp else "CC", "c++" if cpp else "cc")
        flags = ["-std=c++20"] if cpp else ["-std=c11"]
        if shared:
            flags.extend(["-shared", "-fPIC", "-fvisibility=hidden", f"-Wl,-soname,{output.name}"])
        if sanitize:
            flags.extend(["-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                          "-fno-omit-frame-pointer"])
        run.command(compiler, *flags, "-O2", "-Wall", "-Wextra", "-Werror", "-fstack-protector-strong",
                    *(f"-I{path}" for path in includes), source, *libraries, "-o", output)


def role_packages(run, variant, cargo_target):
    result = {}
    for role, src in ROLES.items():
        base = run.directory / variant / role
        install_files(base)
        output = base / ("bin" if WINDOWS else "lib") / shared_name(role)
        if variant == "rust":
            release = cargo_target / "release"
            shutil.copytree(ROOT / "docs/licenses", base / "licenses")
            install_library(role, release / output.name, base)
            if WINDOWS:
                shutil.copyfile(release / (output.name + ".lib"), base / "lib" / f"sshhs_{role}.lib")
        else:
            compile_native(run, src / "comparison/abi.cpp", output, [base / "include"],
                           shared=True, sanitize=variant == "cpp-asan")
        result[role] = base
    return result


def prepend_paths(env, variable, paths):
    existing = env.get(variable)
    parts = [str(path) for path in paths]
    if existing:
        parts.append(existing)
    env[variable] = os.pathsep.join(parts)


def consumer(run, source, name, packages, sanitize=False):
    first = next(iter(packages.values()))
    env = os.environ.copy()
    if WINDOWS:
        libs = [base / "lib" / f"sshhs_{role}.lib" for role, base in packages.items()]
        prepend_paths(env, "PATH", [base / "bin" for base in packages.values()])
    else:
        libs = [f"-L{base / 'lib'}" for base in packages.values()]
        libs.extend(f"-lsshhs_{role}" for role in packages)
        prepend_paths(env, "LD_LIBRARY_PATH", [base / "lib" for base in packages.values()])
    exe = run.directory / (name + (".exe" if WINDOWS else ""))
    compile_native(run, source, exe, [first / "include"], libs, sanitize=sanitize)
    run.command(exe, env=env, timeout=20)


def provider(run, prefix):
    includes, libs = [], []
    env = os.environ.copy()
    if WINDOWS:
        if prefix is None:
            raise ValueError("Set OPENSSL_DIR or --openssl-dir to an x64 OpenSSL 3 SDK.")
        includes.append(prefix / "include")
        libs.append(prefix / "lib/libcrypto.lib")
        prepend_paths(env, "PATH", [prefix / "bin"])
    else:
        multiarch = sysconfig.get_config_var("MULTIARCH") or ""
        include = prefix / "include" if prefix else None
        lib_dirs = []
        if prefix:
            lib_dirs = [p for p in (prefix / "lib" / multiarch, prefix / "lib64", prefix / "lib") if p.is_dir()]
        if env.get("OPENSSL_INCLUDE_DIR"):
            include = Path(env["OPENSSL_INCLUDE_DIR"])
        if include:
            includes.extend([include, include / multiarch])
        if env.get("OPENSSL_LIB_DIR"):
            lib_dirs = [Path(env["OPENSSL_LIB_DIR"])]
        if lib_dirs:
            libs.extend(f"-L{p}" for p in lib_dirs)
            prepend_paths(env, "LD_LIBRARY_PATH", lib_dirs)
        libs.append("-lcrypto")
    if WINDOWS and prefix:
        for dll in sorted((prefix / "bin").glob("libcrypto*.dll")):
            run.note(f"Provider SHA-256 {sha256(dll)}  {dll}")
    for sanitize in (False, True):
        name = "provider-san" if sanitize else "provider"
        exe = run.directory / (name + (".exe" if WINDOWS else ""))
        compile_native(run, ROOT / "tests/provider.cpp", exe, includes, libs, sanitize=sanitize)
        if not WINDOWS and not sanitize:
            run.command("ldd", exe, env=env)
        run.command(exe, env=env, timeout=20)


def publish(staged, destination):
    # Replace each complete file on the same filesystem, after all checks pass.
    for source in sorted(staged.rglob("*")):
        if source.is_file():
            target = destination / source.relative_to(staged)
            target.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as output:
                temporary = Path(output.name)
            try:
                shutil.copy2(source, temporary)
                os.replace(temporary, target)
            finally:
                temporary.unlink(missing_ok=True)


def run_matrix(run, prefix, build):
    run.note(f"Host {platform.platform()} / {platform.machine()} / Python {platform.python_version()}")
    run.note(f"Working directory {run.directory}")
    run.note(f"Source SHA-256 {source_id()}")
    run.command("rustc", "-vV")
    run.command("cargo", "-V")
    if WINDOWS:
        run.command("cl")
    else:
        run.command(os.environ.get("CC", "cc"), "--version")
        run.command(os.environ.get("CXX", "c++"), "--version")
    target = build / "cargo"
    cargo_args = ["--manifest-path", ROOT / "Cargo.toml", "--locked", "--offline", "--target-dir", target]
    for role in ROLES:  # separate builds keep client-only features out of the server
        run.command("cargo", "build", "--release", "--package", f"sshhs-{role}", *cargo_args)

    role_sdks = {}
    for variant in ("rust", "cpp"):
        role_sdks[variant] = role_packages(run, variant, target)
        for role, base in role_sdks[variant].items():
            consumer(run, ROLES[role] / "examples/einbetten.c", f"{variant}-{role}", {role: base})
        consumer(run, ROOT / "tests/einbettung.cpp", f"{variant}-both", role_sdks[variant])
    for variant, packages in (("rust", role_sdks["rust"]), ("cpp", role_packages(run, "cpp-asan", target))):
        for role, base in packages.items():
            consumer(run, ROLES[role] / "examples/einbetten.c", f"{variant}-{role}-asan", {role: base}, sanitize=True)
        consumer(run, ROOT / "tests/einbettung.cpp", f"{variant}-both-asan", packages, sanitize=True)

    env = os.environ.copy()
    env["RUSTFLAGS"] = "-C instrument-coverage -C overflow-checks=yes -C debug-assertions=yes"
    env["LLVM_PROFILE_FILE"] = str(run.directory / "reader-%p-%m.profraw")
    run.note(f"P72 corpus SHA-256 {sha256(ROOT / 'core/tests/packet_reader.rs')}")
    run.note(f"P72 timeout 60s; RUSTFLAGS={env['RUSTFLAGS']}; LLVM_PROFILE_FILE={env['LLVM_PROFILE_FILE']}")
    run.command("cargo", "test", "-p", "sshhs-core", "--test", "packet_reader", *cargo_args,
                "--", "--test-threads=1", env=env, timeout=60)
    profiles = list(run.directory.glob("reader-*.profraw"))
    if not profiles or any(p.stat().st_size == 0 for p in profiles):
        raise RuntimeError("Missing P72 coverage profile")
    for profile in profiles:
        run.note(f"P72 coverage {profile.name} ({profile.stat().st_size} bytes), SHA-256 {sha256(profile)}")
    provider(run, prefix)

    installed = {}
    for role, staged in role_sdks["rust"].items():
        # Current-source regression runs keep the delivered milestone SDKs intact.
        destination = run.directory / "regression-sdk" / role
        publish(staged, destination)
        installed[role] = destination
        artifact = destination / ("bin" if WINDOWS else "lib") / shared_name(role)
        run.note(f"Published {artifact.relative_to(run.directory)}  SHA-256 {sha256(artifact)}")
    for role, base in installed.items():
        consumer(run, ROLES[role] / "examples/einbetten.c", f"installed-{role}", {role: base})
    consumer(run, ROOT / "tests/einbettung.cpp", "installed-both", installed)
    run.note("M0 technical probes passed.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--openssl-dir", type=Path, default=os.getenv("OPENSSL_DIR"),
                        help="OpenSSL 3 SDK prefix (system development package by default on Linux)")
    args = parser.parse_args()
    if sys.platform not in ("win32", "linux") or platform.machine().lower() not in ("amd64", "x86_64"):
        parser.error("The M0 matrix covers 64-bit Windows and Linux on x86-64.")
    build = ROOT / "build" / PLATFORM
    build.mkdir(parents=True, exist_ok=True)
    directory = Path(tempfile.mkdtemp(prefix="lauf-", dir=build))
    with (directory / "lauf.log").open("w", encoding="utf-8") as log:
        run = Run(directory, log)
        try:
            run_matrix(run, args.openssl_dir.resolve() if args.openssl_dir else None, build)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            run.note(f"FAILED: {error}")
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
