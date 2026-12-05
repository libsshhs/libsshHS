"""Check host-key parsing, completion status, listener concurrency and POSIX key ownership."""

import argparse
import base64
import io
import os
import runpy
import socket
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from unittest.mock import MagicMock, patch

from m3_host_identity import listening
from sdk_paths import current_sdk, m0


def client_examples(client, server, driver, work):
    examples = m0.sdk_subdir(client, "examples")
    wrapper = work / "status.c"
    wrapper.write_text("""
#ifdef _WIN32
/* Match exec.c before the first CRT header is pulled in by the public ABI. */
#define _CRT_SECURE_NO_WARNINGS
#else
#define _POSIX_C_SOURCE 200809L
#endif
#include "libsshHS.h"
static int32_t sample_completion(libsshHS_client *ctx, libsshHS_event *out);
#define main packaged_example
#define libsshHS_client_next sample_completion
#include "exec.c"
#undef libsshHS_client_next
#undef main

static uint32_t status;
static int32_t sample_completion(libsshHS_client *ctx, libsshHS_event *out) {
    (void)ctx;
    out->value = status;
    return LIBSSHHS_DONE;
}

int main(int argc, char **argv) {
    if (argc == 2) {
        uint8_t bytes[32];
        if (!host_key(argv[1], bytes)) return 1;
        for (size_t i = 0; i < sizeof(bytes); ++i) {
            if (bytes[i] != i) return 2;
        }
        return 0;
    }
    const uint32_t remote[] = {0, 7, 128, 255, 256, 512, UINT32_MAX};
    const int expected[] = {0, 7, 128, 255, 255, 255, 255};
    for (size_t i = 0; i < sizeof(remote) / sizeof(*remote); ++i) {
        status = remote[i];
        if (drive(NULL, NULL, INVALID_SOCKET) != expected[i]) return 1;
    }
    return 0;
}
""")
    exe = work / ("status.exe" if m0.WINDOWS else "status")
    env = os.environ.copy()
    if m0.WINDOWS:
        libs = [client / "lib/sshhs_client.lib", "Ws2_32.lib"]
        m0.prepend_paths(env, "PATH", [client / "bin"])
    else:
        libs = [f"-L{client / 'lib'}", "-lsshhs_client"]
        m0.prepend_paths(env, "LD_LIBRARY_PATH", [client / "lib"])
    run = m0.Run(work, io.StringIO())
    m0.compile_native(run, wrapper, exe, [examples, client / "include"], libs, sanitize=True)
    run.command(exe, env=env)
    blob = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + bytes(range(32))
    line = b"ssh-ed25519 " + base64.b64encode(blob)
    public = work / "host.pub"
    for data, expected in [(line, 0), (line + b"\n", 0), (line + b"\tcomment\r\n", 0),
                           (line + b" comment", 0), (b"", 1), (line[:-1], 1),
                           (line + b"A", 1), (line[:-1] + b"=", 1),
                           (line.replace(b"ssh-ed25519 ", b"ssh-ed25518 "), 1)]:
        public.write_bytes(data)
        result = subprocess.run([exe, public], env=env, capture_output=True, timeout=10, check=False)
        assert result.returncode == expected and not result.stderr, (result.returncode, result.stderr)
    real = work / ("exec.exe" if m0.WINDOWS else "exec")
    m0.compile_native(run, examples / "exec.c", real, [client / "include"], libs, sanitize=True)
    for key in ("live-host", "live-user"):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key],
                       cwd=work, check=True, timeout=10)
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        port = str(reserve.getsockname()[1])
    lib = server / ("bin/sshhs_server.dll" if m0.WINDOWS else "lib/libsshhs_server.so.1")
    command = [sys.executable, "-B", driver, "--library", lib, "--host-key", "live-host",
               "--public-key", "live-user.pub", "--port", port]
    with listening(command, work) as (child, _):
        result = subprocess.run([real, "127.0.0.1", port, "hotstone", "live-user", "live-host.pub", "hotstone-test"],
                                cwd=work, env=env, capture_output=True, timeout=15, check=True)
        assert result.stdout == b"HotStone SSH test OK\r\n" and not result.stderr, result
        assert child.wait(timeout=5) == 0
    entry = runpy.run_path(str(examples / "hotstone-sk-client.py"))["main"]
    args = ["sk", "--library", "sample", "--public-key", "sample", "--host-key", "sample",
            "--user", "sample", "localhost", "command"]
    with patch.object(sys, "argv", args), patch.object(socket, "create_connection", return_value=MagicMock()):
        for value, expected in ((0, 0), (7, 7), (128, 128), (255, 255), (256, 255),
                                (512, 255), (0xffffffff, 255)):
            dependencies = {"load_api": lambda _: None, "read_public": lambda *_: (None, b"", None),
                            "run_client": lambda *_, value=value, **options: value}
            with patch.dict(entry.__globals__, dependencies):
                assert entry() == expected


def numeric_options(client, server, work):
    env = {k: v for k, v in os.environ.items() if not k.startswith("HS_")}
    for role, sdk in (("client", client), ("server", server)):
        directory = sdk / "bin" if m0.WINDOWS else m0.sdk_subdir(sdk, "examples")
        exe = directory / (role + (".exe" if m0.WINDOWS else ""))
        for port, options, valid in [
            ("65535", {"HS_ATTEMPTS": "4294967295", "HS_REKEY": "18446744073709551615",
                       "HS_M1_STOP_EVENT": "1", "HS_M1_REASON": "-2147483648"}, True),
            ("65536", {}, False), ("22x", {}, False), ("-1", {}, False),
            ("stdio", {"HS_KEX": "4294967296"}, False),
            ("stdio", {"HS_REKEY": "18446744073709551616"}, False),
            ("stdio", {"HS_M1_STOP_EVENT": "1", "HS_M1_REASON": "-2147483649"}, False),
        ]:
            result = subprocess.run([exe, "test", "example", port, "missing-pin.raw"], cwd=work,
                                    env=env | {"HS_M2": "1"} | options, capture_output=True, timeout=5, check=False)
            # A valid option reaches the missing pin. All other cases stop at option parsing.
            expected = b"" if valid else b"Invalid unsigned numeric option"
            assert result.returncode == 125 and result.stderr.strip() == expected, (role, port, result)


def host_io(server, work):
    key = work / "owner-check"
    key.write_bytes(b"fixture")
    key.chmod(0o600)
    if os.name == "posix":
        assert server["read_host_key"](key) == b"fixture"
        with patch.object(os, "geteuid", return_value=key.stat().st_uid + 1):
            try:
                server["read_host_key"](key)
            except ValueError as exc:
                assert "service account" in str(exc)
            else:
                raise AssertionError("Mismatched owner was accepted")

    waiting = threading.Event()
    result = []

    def handle(peer):
        waiting.set()
        return 0 if peer.recv(1) == b"X" else -9

    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        worker = threading.Thread(target=lambda: result.append(server["serve"](listener, handle)), daemon=True)
        worker.start()
        with socket.create_connection(listener.getsockname()) as first:
            assert waiting.wait(3)
            with socket.create_connection(listener.getsockname()) as second:
                second.sendall(b"X")
                worker.join(5)
                assert result == [0]
            first.settimeout(1)
            assert first.recv(1) == b""


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--client-sdk", type=Path, default=current_sdk("client") / m0.PLATFORM)
    parser.add_argument("--server-sdk", type=Path, default=current_sdk("server") / m0.PLATFORM)
    args = parser.parse_args()
    server = args.server_sdk.resolve()
    driver = (server / "bin" if m0.WINDOWS else m0.sdk_subdir(server, "examples")) / "hotstone-testserver.py"
    with tempfile.TemporaryDirectory() as scratch:
        client_examples(args.client_sdk.resolve(), args.server_sdk.resolve(), driver, Path(scratch))
        numeric_options(args.client_sdk.resolve(), args.server_sdk.resolve(), Path(scratch))
        host_io(runpy.run_path(str(driver)), Path(scratch))
    print("Client examples, numeric options for both roles and listener passed on " + m0.PLATFORM + ".")
