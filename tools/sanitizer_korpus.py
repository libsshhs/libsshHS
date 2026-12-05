"""Build and run bounded libFuzzer delivery tests of the first-party SSH code."""

import argparse
import hashlib
import os
import re
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import windows_sanitizer

ROOT = Path(__file__).resolve().parents[1]


def replay_all_session_seeds(build, exe, env):
    """Replay each 16-bit P64 seed once and verify libFuzzer's per-file acknowledgements."""
    started = time.monotonic()
    completed = []
    batch_size = 512
    log = build / "p64-replay.log"
    print(f"P64 {build.name}: replaying 65536 fixed inputs in ascending order", flush=True)
    with log.open("wb") as stream:
        for first in range(0, 1 << 16, batch_size):
            names = []
            with tempfile.TemporaryDirectory() as temp:
                for seed in range(first, first + batch_size):
                    name = f"{seed:04x}"
                    (Path(temp) / name).write_bytes(seed.to_bytes(2, "big") + b"\x00\x00")
                    names.append(name)
                # Individual files select replay mode. A directory would start corpus fuzzing.
                run = subprocess.run([exe, "-runs=1", "-seed=4253", "-timeout=15", "-rss_limit_mb=512", *names],
                                     cwd=temp, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
            stream.write(run.stdout)
            stream.flush()
            observed = re.findall(r"^Executed ([0-9a-f]{4}) in \d+ ms\r*$",
                                  run.stdout.decode("utf-8", errors="replace"), re.MULTILINE)
            if run.returncode or observed != names:
                raise RuntimeError(f"P64 {names[0]}..{names[-1]}: exit {run.returncode}, "
                                   f"{len(observed)} acknowledgements; see {log}")
            completed.extend(observed)
            if len(completed) % 4096 == 0:
                print(f"P64 {build.name}: {len(completed)}/65536", flush=True)
    manifest = ("\n".join(completed) + "\n").encode("ascii")
    pending = build / "p64-seeds.txt.tmp"
    pending.write_bytes(manifest)
    pending.replace(build / "p64-seeds.txt")
    print(f"P64 {build.name}: 65536 distinct seeds, sha256={hashlib.sha256(manifest).hexdigest()}, "
          f"elapsed={time.monotonic() - started:.1f}s", flush=True)


def timed_case(build, exe, case, seconds, env):
    log = build / f"p{case}-timed.log"
    with tempfile.TemporaryDirectory(dir=build) as temp, log.open("wb") as stream:
        corpus = Path(temp)
        for i in range(32):
            (corpus / str(i)).write_bytes(bytes([i * 8, i, 1 + i * 7, 255 - i]))
        subprocess.run([exe, corpus, f"-max_total_time={seconds}", "-max_len=4", "-seed=4253",
                        "-timeout=15", "-rss_limit_mb=512", f"-artifact_prefix={corpus}{os.sep}"],
                       cwd=build, env=env, stdout=stream, stderr=subprocess.STDOUT, timeout=seconds+60, check=True)
    print(f"P{case} {build.name} " + log.read_text(errors="replace").splitlines()[-1], flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--seconds", type=int, default=0, help="additional time per fixture target after the fixed regression runs")
    mode.add_argument("--all-p64-seeds", action="store_true", help="replay all 65536 P64 session seeds exactly once")
    args = parser.parse_args()
    if args.seconds < 0:
        parser.error("--seconds must be nonnegative")
    win = sys.platform == "win32"
    target = "x86_64-pc-windows-msvc" if win else "x86_64-unknown-linux-gnu"
    build = args.output.resolve() / target
    build.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    flags = ["-Coverflow-checks=yes", "-Cdebug-assertions=yes", "-Cpasses=sancov-module",
             "-Cllvm-args=-sanitizer-coverage-level=3",
             "-Cllvm-args=-sanitizer-coverage-inline-8bit-counters",
             "-Cllvm-args=-sanitizer-coverage-pc-table"]
    if not win:
        # Nightly Rust instruments the library itself. Clang links one shared sanitizer runtime.
        flags.extend(["-Zsanitizer=address", "-Zexternal-clangrt"])
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(flags)
    subprocess.run(["cargo", "build", "--locked", "--offline", "--release", "--target", target,
                    "--example", "delivery_checks", "--target-dir", build / "cargo"],
                   cwd=ROOT, env=env, check=True)
    example = build / "cargo" / target / "release/examples"
    source = ROOT / "tests/sanitizers/driver.cpp"
    targets = []
    cases = [(64, 64)] if args.all_p64_seeds else [(63, 512), (64, 64), (65, 512)]
    for case, runs in cases:
        exe = build / (f"p{case}.exe" if win else f"p{case}")
        targets.append((case,exe))
        if win:
            lib = Path(env["OPENSSL_DIR"]) / "lib"
            libraries = [example / "delivery_checks.lib", "/INCLUDE:main", f"/LIBPATH:{lib}",
                         "clang_rt.fuzzer_MD-x86_64.lib", "libssl.lib", "libcrypto.lib", "ws2_32.lib",
                         "userenv.lib", "bcrypt.lib", "ntdll.lib", "advapi32.lib", "crypt32.lib",
                         "secur32.lib", "ole32.lib", "dbghelp.lib", "synchronization.lib"]
            if clang := windows_sanitizer.compiler():
                compile_cmd, command = windows_sanitizer.commands(clang, source, exe, [], libraries, case)
                subprocess.run(compile_cmd, cwd=build, env=env, check=True)
            else:
                command = ["cl", "/nologo", "/W4", "/WX", "/O2", "/Zi", "/MD", "/GS", "/EHsc", "/std:c++20",
                           "/fsanitize=address", f"/DHS_CORPUS={case}", source, f"/Fe{exe}", "/link",
                           "/SUBSYSTEM:CONSOLE", *libraries]
        else:
            command = [env.get("CXX", "clang++"), "-std=c++20", "-O2", "-Wall", "-Wextra", "-Werror",
                       "-fstack-protector-strong", "-fno-omit-frame-pointer", "-fno-sanitize-recover=all",
                       "-fsanitize=fuzzer,address,undefined", f"-DHS_CORPUS={case}", source,
                       example / "libdelivery_checks.a"]
            if env.get("OPENSSL_LIB_DIR"):
                command.append("-L" + env["OPENSSL_LIB_DIR"])
            command += ["-lssl", "-lcrypto", "-ldl", "-lpthread", "-lm", "-o", exe]
        subprocess.run(command, cwd=build, env=env, check=True)
        if args.all_p64_seeds:
            replay_all_session_seeds(build, exe, env)
            return
        with tempfile.TemporaryDirectory(dir=build) as temp:
            corpus = Path(temp)
            for i in range(32):
                (corpus / str(i)).write_bytes(bytes([i * 8, i, 1 + i * 7, 255 - i]))
            print(f"P{case} {target} runs={runs}, 32 fixture seeds, RSS limit 512 MiB", flush=True)
            subprocess.run([exe, corpus, f"-runs={runs}", "-max_len=4", "-seed=4253",
                            "-timeout=15", "-rss_limit_mb=512", f"-artifact_prefix={corpus}{os.sep}"],
                           cwd=build, env=env, timeout=180, check=True)
    if args.seconds:
        with ThreadPoolExecutor(max_workers=len(targets)) as pool:
            results = [pool.submit(timed_case,build,exe,case,args.seconds,env) for case,exe in targets]
            for result in results:
                result.result()


if __name__ == "__main__":
    main()
