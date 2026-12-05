"""Run the M2 session schedules with a 256 MiB process budget and 60 s deadline."""

import json
import subprocess as sp
import sys
from pathlib import Path

from m1_parser import MEMORY_LIMIT, PLATFORM, ROOT


def main():
    target = ROOT / "build/m2" / PLATFORM / "cargo"
    args = [
        "cargo",
        "test",
        "--offline",
        "--locked",
        "--release",
        "-p",
        "sshhs-core",
        "--test",
        "m2_sessions",
        "--no-run",
        "--message-format=json",
        "--target-dir",
        str(target),
    ]
    result = sp.check_output(args, cwd=ROOT)
    binaries = [
        item["executable"]
        for item in map(json.loads, result.splitlines())
        if item.get("executable") and item["target"]["name"] == "m2_sessions"
    ]
    if len(binaries) != 1:
        raise RuntimeError("Expected exactly one session test executable")
    print(PLATFORM, "limit", MEMORY_LIMIT, "bytes, 60 seconds", flush=True)
    sp.run(
        [
            sys.executable,
            str(Path(__file__).with_name("m1_parser.py")),
            "--run-limited",
            binaries[0],
        ],
        check=True,
        timeout=65,
    )


if __name__ == "__main__":
    main()
