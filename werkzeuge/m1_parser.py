"""Build and run the fixed parser corpora with coverage, checked arithmetic and a time limit."""

import hashlib
import json
import os
import subprocess as sp
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PLATFORM = "windows-x64" if os.name == "nt" else "linux-x64"
BUILD = ROOT / "build/m1" / PLATFORM
MEMORY_LIMIT = 256 * 1024 * 1024


def limited_test(executable):
    """Apply the process budget before the instrumented binary starts."""
    if os.name == "nt":
        import ctypes as c
        from ctypes import wintypes as w

        class Basic(c.Structure):
            _fields_ = [
                ("process_time", c.c_int64),
                ("job_time", c.c_int64),
                ("flags", w.DWORD),
                ("min_ws", c.c_size_t),
                ("max_ws", c.c_size_t),
                ("processes", w.DWORD),
                ("affinity", c.c_size_t),
                ("priority", w.DWORD),
                ("schedule", w.DWORD),
            ]

        class Extended(c.Structure):
            _fields_ = [
                ("basic", Basic),
                ("io", c.c_uint64 * 6),
                ("process_memory", c.c_size_t),
                ("job_memory", c.c_size_t),
                ("peak_process", c.c_size_t),
                ("peak_job", c.c_size_t),
            ]

        kernel = c.WinDLL("kernel32", use_last_error=True)
        kernel.CreateJobObjectW.restype = w.HANDLE
        kernel.GetCurrentProcess.restype = w.HANDLE
        kernel.SetInformationJobObject.argtypes = [
            w.HANDLE,
            c.c_int,
            c.c_void_p,
            w.DWORD,
        ]
        kernel.AssignProcessToJobObject.argtypes = [w.HANDLE, w.HANDLE]
        job = kernel.CreateJobObjectW(None, None)
        info = Extended()
        info.basic.flags = 0x100  # JOB_OBJECT_LIMIT_PROCESS_MEMORY
        info.process_memory = MEMORY_LIMIT
        if (
            not job
            or not kernel.SetInformationJobObject(job, 9, c.byref(info), c.sizeof(info))
            or not kernel.AssignProcessToJobObject(job, kernel.GetCurrentProcess())
        ):
            raise c.WinError(c.get_last_error())
        # This short-lived wrapper retains the job handle until its child exits.
    else:
        import resource

        resource.setrlimit(resource.RLIMIT_AS, (MEMORY_LIMIT, MEMORY_LIMIT))
    sp.run([executable, "--nocapture", "--test-threads=1"], timeout=60, check=True)


def main():
    BUILD.mkdir(parents=True, exist_ok=True)
    run = Path(tempfile.mkdtemp(prefix="p63-", dir=BUILD))
    env = {
        **os.environ,
        "RUSTFLAGS": "-C instrument-coverage -C overflow-checks=yes -C debug-assertions=yes",
        "LLVM_PROFILE_FILE": str(run / "build-%p-%m.profraw"),
    }
    command = [
        "cargo",
        "test",
        "--locked",
        "--offline",
        "--no-run",
        "-p",
        "sshhs-core",
        "--tests",
        "--message-format=json",
        "--target-dir",
        str(BUILD / "coverage"),
    ]
    result = sp.run(command, cwd=ROOT, env=env, stdout=sp.PIPE, check=True)
    tests = {}
    for line in result.stdout.splitlines():
        item = json.loads(line)
        if item.get("executable") and item["target"]["name"] in (
            "packet_reader",
            "m1_corpus",
        ):
            tests[item["target"]["name"]] = item["executable"]
    if len(tests) != 2:
        raise RuntimeError("Missing compiled corpora")
    print(
        "P63",
        PLATFORM,
        "wire cap 35000 bytes, process memory cap 256 MiB, timeout 60s",
        flush=True,
    )
    for name in sorted(tests):
        source = ROOT / "kern/tests" / (name + ".rs")
        print(
            name,
            "corpus_sha256",
            hashlib.sha256(source.read_bytes()).hexdigest(),
            flush=True,
        )
        print(
            "reader_sha256",
            hashlib.sha256((ROOT / "kern/src/packet.rs").read_bytes()).hexdigest(),
        )
        print(
            "binary_sha256",
            hashlib.sha256(Path(tests[name]).read_bytes()).hexdigest(),
            flush=True,
        )
        env["LLVM_PROFILE_FILE"] = str(run / (name + "-%p.profraw"))
        start = time.monotonic()
        sp.run(
            [sys.executable, __file__, "--run-limited", tests[name]],
            env=env,
            timeout=65,
            check=True,
        )
        (profile,) = run.glob(name + "-*.profraw")
        if not profile.stat().st_size:
            raise RuntimeError("Empty coverage profile")
        print(
            "seconds",
            round(time.monotonic() - start, 3),
            "coverage",
            profile,
            "bytes",
            profile.stat().st_size,
            flush=True,
        )


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--run-limited":
        limited_test(sys.argv[2])
    else:
        main()
