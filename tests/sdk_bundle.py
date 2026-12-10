"""Build a separate C/C++ program using only the public SDK and exercise both roles."""
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main(work, cmake_wheel=None):
    sdk = work / "Installed SDK"
    with zipfile.ZipFile(ROOT / "output/sdk/libsshHS-0.12.0-beta.3-SDK-standalone.zip") as archive:
        archive.extractall(sdk)
    for line in (sdk / "SHA256SUMS").read_text().splitlines():
        digest, name = line.split(maxsplit=1)
        if hashlib.sha256((sdk / name).read_bytes()).hexdigest() != digest:
            raise ValueError(f"Bad SDK member: {name}")
    src = work / "consumer"
    shutil.copytree(ROOT / "tests/sdk_consumer", src)
    env = os.environ.copy()
    cmake = shutil.which("cmake")
    if cmake_wheel:
        with zipfile.ZipFile(cmake_wheel) as archive:
            archive.extractall(work / "cmake-tool")
        cmake = work / "cmake-tool/cmake/data/bin/cmake"
        cmake.chmod(0o755)
    if os.name == "nt":
        if not cmake:
            base = Path(os.environ["ProgramFiles(x86)"]) / "Microsoft Visual Studio"
            cmake = str(next(base.glob("*/*/Common7/IDE/CommonExtensions/Microsoft/CMake/CMake/bin/cmake.exe")))
        env["PATH"] = str(sdk / "windows-x64/bin") + os.pathsep + env["PATH"]
    if cmake:
        subprocess.run([cmake, "-S", src, "-B", work / "build", "-DCMAKE_PREFIX_PATH=" + str(sdk),
                        *(["-A", "x64"] if os.name == "nt" else [])], check=True)
        subprocess.run([cmake, "--build", work / "build", "--config", "Release"], check=True)
        binary = next((work / "build").rglob("native_session.exe" if os.name == "nt" else "native_session"))
    else:
        flags = ["-I", str(sdk / "include"), "-Wall", "-Wextra", "-Werror"]
        subprocess.run(["cc", "-std=c11", *flags, "-c", src / "native_session.c", "-o", work / "native.o"], check=True)
        binary = work / "native_session"
        lib = sdk / "linux-x64/lib"
        subprocess.run(["c++", "-std=c++17", *flags, src / "versions.cpp", work / "native.o",
                        "-L", lib, "-lsshhs_server", "-lsshhs_client", "-Wl,-rpath," + str(lib), "-o", binary], check=True)
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    keys = [work / name for name in ("host", "identity")]
    for key in keys:
        key.write_bytes(Ed25519PrivateKey.generate().private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, serialization.NoEncryption()))
    subprocess.run([binary, *keys], env=env, cwd=work, check=True, timeout=20)
    subprocess.run([sys.executable, "-B", __file__, "--verify-binding", work], env=env, check=True, timeout=20)


def verify_binding(work):
    sdk = work / "Installed SDK"
    keys = [work / name for name in ("host", "identity")]
    sys.path.insert(0, str(sdk / "python"))
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from libsshhs import Library
    for role, key in zip(("server", "client"), keys):
        path = (sdk / "windows-x64/bin" / f"sshhs_{role}.dll" if os.name == "nt"
                else sdk / "linux-x64/lib" / f"libsshhs_{role}.so.1")
        with Library(role, path).signer(key.read_bytes()) as (pub, sign):
            Ed25519PublicKey.from_public_bytes(pub).verify(sign(b"SDK consumer"), b"SDK consumer")
        try:
            sign(b"expired")
        except ValueError:
            pass
        else:
            raise AssertionError("Released native signer still callable")
    print("Both SDK signing callbacks verify and reject access after key release")


if __name__ == "__main__":
    if sys.argv[1:2] == ["--verify-binding"]:
        verify_binding(Path(sys.argv[2]))
    else:
        with tempfile.TemporaryDirectory(prefix="libsshHS-sdk-") as directory:
            main(Path(directory), sys.argv[2] if sys.argv[1:2] == ["--cmake-wheel"] else None)
