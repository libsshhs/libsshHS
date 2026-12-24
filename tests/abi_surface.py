"""Exercise every role export declared in the selected public header, without network I/O."""
import argparse
import ctypes as c
import os
from pathlib import Path
import re
import subprocess
import tempfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ROOT = Path(__file__).resolve().parents[1]
P, N, U, I = c.c_void_p, c.c_size_t, c.c_uint32, c.c_int32


def declarations(header):
    signatures = {}
    pattern = r"^LIBSSHHS_(CLIENT|SERVER)_API ([^;]*?)(libsshHS_\w+)\(([^()]*)\) LIBSSHHS_NOEXCEPT;"
    for role, result, symbol, arguments in re.findall(pattern, header, re.M):
        assert symbol.startswith("libsshHS_" + role.lower() + "_") and symbol not in signatures
        def native(field):
            if "*" in field or "[" in field:
                return P
            return {"uint32_t": U, "int32_t": I, "size_t": N, "void": None}[field.split()[0]]
        params = [] if arguments == "void" else [native(a) for a in arguments.split(",")]
        signatures[symbol] = native(result), params
    assert len(signatures) == len(re.findall(r"^LIBSSHHS_(?:CLIENT|SERVER)_API ", header, re.M))
    if os.name != "nt":
        for name in ("set_auth_method", "set_rsa_host_key", "set_rsa_key_file",
                     "set_public_key_blob", "set_socks5"):
            signatures.pop("libsshHS_client_" + name, None)
    return signatures


def check(role, path, signatures, key_bytes):
    dll = c.CDLL(str(path.resolve(strict=True)))
    prefix = "libsshHS_" + role + "_"
    exports = {k for k in signatures if k.startswith(prefix)}
    seen = set()

    def call(name, *args):
        symbol = prefix + name
        fn = getattr(dll, symbol)
        fn.restype, fn.argtypes = signatures[symbol]
        assert len(args) == len(fn.argtypes)
        result = fn(*args)
        seen.add(symbol)
        return result

    assert call("abi_version") == 1
    assert c.string_at(call("version")).startswith(b"0.12.0")
    if prefix + "privsep_version" in exports:
        assert call("privsep_version") == 1
    key, public, sig = P(), c.create_string_buffer(32), c.create_string_buffer(64)
    assert call("key_import", key_bytes, len(key_bytes), None, 0, 64, c.byref(key), public) == 0
    assert key.value
    try:
        assert call("key_sign", key, b"test", 4, sig) == 0
        Ed25519PublicKey.from_public_bytes(public.raw).verify(sig.raw, b"test")
    finally:
        call("key_free", key)

    def exercise(name, args, expected):
        ctx = call("new")
        assert ctx
        try:
            result = call(name, ctx, *args)
            print(prefix + name, result, flush=True)
            assert result == 0 if expected == "ok" else result < 0, (name, result)
        finally:
            call("free", ctx)

    # Memory is aligned and at least as large as each declared ABI 1 output.
    # An empty configuration and requests in the wrong state must be rejected.
    zero = (c.c_uint64 * 64)()
    commands = (c.c_char_p * 1)(b"true")
    info = (c.c_uint64 * 64)()
    info[0] = c.sizeof(info)
    valid = {
        "transport_info": ((c.c_uint64 * 64)(),), "transport_info_v2": (info,),
        "set_revoked_certificates": (None, 0), "set_revocation_selectors": (None, 0),
        "set_agent_forward": (), "set_sftp": (), "set_security_key": (b"ssh:test", 8, 1),
        "set_exec_channels": (commands, 1, 32768),
        "set_forward_endpoint": (1, b"localhost", 9, 2222),
    }
    rejected = {
        "configure": (zero,), "start": (zero,), "next": (zero,), "reply": (None, 0),
        "request_rekey": (),
    }
    if role == "client":
        if prefix + "set_auth_method" in exports:
            valid["set_auth_method"] = (1,)
            rejected["set_auth_method"] = (3,)
        if prefix + "set_socks5" in exports:
            valid["set_socks5"] = ()
            rejected.update(set_rsa_host_key=(None, 0), set_public_key_blob=(zero, 10, 0),
                            set_rsa_key_file=(zero, 10, None, 0, 0))
        valid.update(set_sftp_pipeline=(4,), add_directory_channel=(1, 32768))
        rejected.update(add_session=(zero, 32768), start_host_certificate=(zero, b"localhost", public),
                        cancel_forward=(), request_ping=(b"ping", 4, 1000))
        ctx, length = call("new"), N(1)
        assert ctx
        try:
            if prefix + "auth_banner" in exports:
                assert call("auth_banner", ctx, c.byref(length)) is None and length.value == 0
            assert call("sftp_pending", ctx, None, 0) < 0
            assert call("set_sftp_pipeline", ctx, 4) == 0
            assert call("sftp_pending", ctx, None, 0) == 0
        finally:
            call("free", ctx)
    else:
        valid.update(set_session_handler=(32768,), set_remote_forward=(None, 0))
        rejected.update(start_user_certificate=(zero, public),
                        start_user_certificate_with_policy=(zero, public, 0),
                        add_session_account=(b"", public))
    for name, args in valid.items():
        exercise(name, args, "ok")
    for name, args in rejected.items():
        exercise(name, args, "error")
    ctx = call("new")
    assert ctx
    try:
        assert call("stop", ctx, -1) == -1
        assert call("stop", ctx, -11) == 0
        assert call("stop", ctx, -11) == 0
    finally:
        call("free", ctx)
    assert seen == exports, sorted(exports - seen)
    print(role, "PASS", len(seen), "exports", flush=True)


def main():
    if not __debug__:
        raise RuntimeError("Run without -O so contract checks stay active")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--header", type=Path, default=ROOT / "include/libsshHS.h")
    parser.add_argument("--client", type=Path, required=True)
    parser.add_argument("--server", type=Path, required=True)
    args = parser.parse_args()
    signatures = declarations(args.header.read_text(encoding="utf-8"))
    with tempfile.TemporaryDirectory() as work:
        key = Path(work) / "fixture"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
        for role in ("client", "server"):
            check(role, getattr(args, role), signatures, key.read_bytes())
    print("PASS", len(signatures), "entry points")


if __name__ == "__main__":
    main()
