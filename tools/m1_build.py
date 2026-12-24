"""Build the current role SDKs, link external C hosts and check their installed dependencies."""

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import m0

ROOT = m0.ROOT
PLATFORM = m0.PLATFORM
WIN = m0.WINDOWS


def notices(sdk, metadata, openssl_notice):
    shutil.copytree(ROOT / "docs/licenses", sdk / "licenses")
    for pkg in metadata["packages"]:
        if pkg["source"] is None:
            continue
        base = Path(pkg["manifest_path"]).parent
        files = [
            p
            for p in base.iterdir()
            if p.is_file() and p.name.startswith(("LICENSE", "COPYING"))
        ]
        if not files:
            raise RuntimeError(f"License text missing for {pkg['name']}")
        dst = sdk / "licenses" / (pkg["name"] + "-" + pkg["version"])
        dst.mkdir()
        for source in files:
            shutil.copyfile(source, dst / source.name)
    if openssl_notice:
        shutil.copyfile(openssl_notice, sdk / "licenses" / "OpenSSL.txt")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-analysis", action="store_true",
                        help="explicitly request the mandatory Linux SDK analysis")
    parser.add_argument("--openssl-notice", type=Path, required=WIN)
    parser.add_argument(
        "--output",
        type=Path,
        help="write build results and SDKs below this directory instead of the project",
    )
    args = parser.parse_args()
    if sys.platform.startswith("linux") or args.native_analysis:
        subprocess.run([sys.executable, "-B", str(ROOT / "tools/native_analyse.py")], check=True)
    version = m0.source_version()
    milestone = m0.sdk_milestone(version)
    build = (args.output.resolve() if args.output else ROOT) / "build" / milestone / PLATFORM
    target = build / "cargo"
    build.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    prefix = Path(env["OPENSSL_DIR"]) if "OPENSSL_DIR" in env else None
    if WIN and prefix is None:
        parser.error("OPENSSL_DIR must point to an x64 development SDK")
    cargo_home = Path(env.get("CARGO_HOME", Path.home() / ".cargo")).resolve()
    flags = [f"--remap-path-prefix={ROOT}=libsshhs",
             f"--remap-path-prefix={cargo_home}=cargo",
             f"--remap-path-prefix={build}=build"]
    if WIN:
        flags.extend(["-Ccontrol-flow-guard=yes", "-Clink-arg=/guard:cf", "-Clink-arg=/CETCOMPAT",
                      "-Clink-arg=/PDBALTPATH:%_PDB%"])
        import ctypes
        crypto = ctypes.CDLL(str(prefix / "bin/libcrypto-3-x64.dll"), winmode=0x900)
        crypto.OpenSSL_version_num.restype = ctypes.c_ulong
        version_num = crypto.OpenSSL_version_num()
        if version_num < 0x305000a0:
            parser.error("Windows delivery requires OpenSSL 3.5.10 or later")
    inherited = env.get("CARGO_ENCODED_RUSTFLAGS")
    if inherited is None:
        inherited = "\x1f".join(env.get("RUSTFLAGS", "").split())
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(filter(None, [inherited, *flags]))
    with (tempfile.TemporaryDirectory(dir=build) as probe_dir,
          (build / "provider-build.log").open("w", encoding="utf-8") as log):
        m0.provider(m0.Run(Path(probe_dir), log), prefix)
    # Build each role on its own: one workspace build merges the feature sets and
    # compiles the client-only Windows authentication into the server library.
    for role in m0.ROLES:
        subprocess.run(
            [
                "cargo",
                "build",
                "--package",
                f"sshhs-{role}",
                "--release",
                "--locked",
                "--target-dir",
                str(target),
            ],
            cwd=ROOT,
            env=env,
            check=True,
        )
    meta = json.loads(
        subprocess.check_output(
            [
                "cargo",
                "metadata",
                "--locked",
                "--offline",
                "--format-version",
                "1",
                "--filter-platform",
                "x86_64-pc-windows-msvc" if WIN else "x86_64-unknown-linux-gnu",
            ],
            cwd=ROOT,
        )
    )
    with (
        tempfile.TemporaryDirectory(dir=build) as temp,
        tempfile.TemporaryDirectory(prefix="hotstone-consumer-") as outside,
    ):
        stage = Path(temp)
        external = Path(outside)
        packages = {}
        for role, src in m0.ROLES.items():
            sdk = stage / role
            m0.install_files(sdk)
            if role == "client":
                example_dir = sdk / "examples"
                example_dir.mkdir(exist_ok=True)
                shutil.copyfile(src / "examples/hotstone-sk-client.py", example_dir / "hotstone-sk-client.py")
                shutil.copyfile(src / "examples/hotstone-session.py", example_dir / "hotstone-session.py")
                for name in ("hotstone_console.py", "login_keys.py", "login_banner.txt"):
                    shutil.copyfile(src / "login" / name, example_dir / name)
                shutil.copyfile(src / "examples/hotstone-forward.py", example_dir / "hotstone-forward.py")
                shutil.copyfile(src / "examples/agent_protocol.py", example_dir / "agent_protocol.py")
                shutil.copyfile(m0.ROLES["server"] / "examples/forward_endpoints.py", example_dir / "forward_endpoints.py")
                shutil.copyfile(src / "examples/exec.c", example_dir / "exec.c")
            else:
                example_dir = sdk / ("bin" if WIN else "examples")
                example_dir.mkdir(exist_ok=True)
                shutil.copyfile(src / "examples/hotstone-testserver.py", example_dir / "hotstone-testserver.py")
                shutil.copyfile(src / "examples/sftp_root.py", example_dir / "sftp_root.py")
                shutil.copyfile(src / "examples/forward_endpoints.py", example_dir / "forward_endpoints.py")
                if WIN:
                    shutil.copyfile(src / "examples/host_signer_windows.py", example_dir / "host_signer_windows.py")
            notices(sdk, meta, args.openssl_notice)
            name = m0.shared_name(role)
            m0.install_library(role, target / "release" / name, sdk)
            if WIN:
                shutil.copyfile(
                    target / "release" / (name + ".lib"),
                    sdk / "lib" / f"sshhs_{role}.lib",
                )
                for name in ("libcrypto-3-x64.dll", "libssl-3-x64.dll"):
                    shutil.copyfile(prefix / "bin" / name, sdk / "bin" / name)
                # Resolve imports using only this package and the system directory.
                subprocess.run(
                    [
                        sys.executable,
                        "-c",
                        (
                            "import ctypes,sys; d=ctypes.WinDLL(sys.argv[1],winmode=0x900); "
                            "f=getattr(d,sys.argv[2]); f.restype=ctypes.c_char_p; "
                            f"assert f()=={version.encode()!r}"
                        ),
                        str(sdk / "bin" / m0.shared_name(role)),
                        f"libsshHS_{role}_version",
                    ],
                    check=True,
                )
            packages[role] = external / role
            shutil.copytree(sdk, packages[role])
            external_source = external / (role + ".c")
            shutil.copyfile(src / "examples/einbetten.c", external_source)
            with (build / f"{role}-build.log").open("w", encoding="utf-8") as log:
                run = m0.Run(build, log)
                for sanitize in (False, True):
                    name = f"abi-{role}" + ("-san" if sanitize else "")
                    m0.consumer(m0.Run(external, log), external_source, name,
                                {role: packages[role]}, sanitize=sanitize)
                exe = build / (role + (".exe" if WIN else ""))
                includes = [sdk / "include"]
                if WIN:
                    includes.append(prefix / "include")
                    libs = [
                        sdk / "lib" / f"sshhs_{role}.lib",
                        prefix / "lib/libcrypto.lib",
                        "Ws2_32.lib",
                    ]
                else:
                    if env.get("OPENSSL_INCLUDE_DIR"):
                        inc = Path(env["OPENSSL_INCLUDE_DIR"])
                        includes.extend([inc, inc / "x86_64-linux-gnu"])
                    libs = [
                        f"-L{sdk / 'lib'}",
                        "-Wl,-rpath,$ORIGIN/../lib",
                        f"-lsshhs_{role}",
                    ]
                    if env.get("OPENSSL_LIB_DIR"):
                        libs.append("-L" + env["OPENSSL_LIB_DIR"])
                    libs.append("-lcrypto")
                m0.compile_native(run, src / "examples/m1.c", exe, includes, libs)
                probe = sdk / ("bin" if WIN else "examples") / exe.name
                probe.parent.mkdir(exist_ok=True)
                shutil.copyfile(exe, probe)
                if not WIN:
                    probe.chmod(0o755)
        with (build / "both-build.log").open("w", encoding="utf-8") as log:
            external_source = external / "both.cpp"
            shutil.copyfile(ROOT / "tests/einbettung.cpp", external_source)
            for sanitize in (False, True):
                name = "abi-both-san" if sanitize else "abi-both"
                m0.consumer(m0.Run(external, log), external_source, name, packages, sanitize=sanitize)
        # A failed check must leave the previously published SDKs in place.
        for role, src in m0.ROLES.items():
            base = args.output.resolve() / src.name if args.output else src
            m0.publish(stage / role, base / "packages" / milestone / PLATFORM)


if __name__ == "__main__":
    main()
