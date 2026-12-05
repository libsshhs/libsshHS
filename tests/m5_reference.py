"""Re-run the fixed OpenSSH references and a cross-platform HotStone pair."""
import argparse
import os
import shutil
import subprocess as sp
import sys
import tempfile
from pathlib import Path

from m4_parallel_exec import ROOT, child, sdk
from sdk_paths import generate, m0


def cross(windows, output):
    with tempfile.TemporaryDirectory(dir=ROOT/"build/m5", prefix="ref-") as tmp, tempfile.TemporaryDirectory() as native:
        work, keys = Path(tmp), Path(native)
        for key in ("host", "user"):
            generate(keys, key, "ssh-keygen")
            for suffix in (".seed", ".pub.raw"):
                shutil.copyfile(keys/(key+suffix), work/(key+suffix))
        def executable(role, win):
            return sdk(role, win) / ("bin" if win else "beispiel") / (role + (".exe" if win else ""))
        args = ["hotstone", "hotstone-m1", "stdio", "host.pub.raw"]
        env = {**os.environ, "HS_M2":"1", "WSLENV":"HS_M2:" + os.environ.get("WSLENV","")}
        with (
            child([executable("server", not windows), *args], cwd=work, env=env, stdin=sp.PIPE, stdout=sp.PIPE) as s,
            child([executable("client", windows), *args], cwd=work, env=env, stdin=s.stdout, stdout=s.stdin) as c,
        ):
            s.stdout.close()
            s.stdin.close()
            assert c.wait(timeout=12) == 23 and s.wait(timeout=12) == 23
        assert (work/"remote.stdout").read_bytes() == b"M1-OUT\n" and (work/"remote.stderr").read_bytes() == b"M1-ERR\n"
        lines = []
        for name in ("client", "server"):
            trace = (work/(name+".trace")).read_text().splitlines()
            assert trace[-1] == "RESULT 0 23" and trace[-2].startswith("KEX ")
            lines.append(f"{name} {trace[-2]} {trace[-1]}")
        assert lines[0].split()[1:] == lines[1].split()[1:]
        output.write_text("\n".join(lines)+"\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--windows", action="store_true")
    parser.add_argument("--references", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    platform = "windows" if args.windows else "linux"
    for version in ("9.9p2", "10.0p1", "10.6p2"):
        ref = args.references/version
        for mode, flags in (("default", ["--live"]), ("pairs", [])):
            cmd = [sys.executable, "-B", ROOT/"werkzeuge/m2_test.py", "--sdk-version", m0.source_version(),
                   "--ssh", ref/"ssh", "--sshd", ref/"sshd", *flags, *(["--windows"] if args.windows else [])]
            with (args.out/f"{platform}-{version}-{mode}.log").open("w") as log:
                sp.run(cmd, stdout=log, stderr=sp.STDOUT, check=True, timeout=360)
            print(platform, version, mode, "OK", flush=True)
    cross(args.windows, args.out/f"{platform}-client-eigenverbund.log")


if __name__ == "__main__":
    main()
