"""Ed25519 host signer for one Windows worker, connected through a local SID-restricted pipe."""

import _winapi as win
import argparse
import ctypes as C
import re
import runpy
import struct
import sys
import threading
from contextlib import contextmanager
from ctypes import wintypes as W
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def pipe_name(name):
    if not re.fullmatch(r"[a-zA-Z0-9_-]{1,60}", name):
        raise ValueError("Invalid local signer pipe name")
    return "\\\\.\\pipe\\libsshHS-host-" + name


@contextmanager
def listener(name, sid):
    if not re.fullmatch(r"S-1-(?:[0-9]+-){1,15}[0-9]+", sid):
        raise ValueError("Expected the worker account SID")
    class Attributes(C.Structure):
        _fields_ = [("length", W.DWORD), ("descriptor", C.c_void_p), ("inherit", W.BOOL)]
    adv = C.WinDLL("advapi32", use_last_error=True)
    convert = adv.ConvertStringSecurityDescriptorToSecurityDescriptorW
    convert.argtypes = [W.LPCWSTR, W.DWORD, C.POINTER(C.c_void_p), C.POINTER(W.DWORD)]
    free = C.WinDLL("kernel32", use_last_error=True).LocalFree
    free.argtypes, free.restype = [C.c_void_p], C.c_void_p
    descriptor = C.c_void_p()
    # Specific data rights exclude FILE_CREATE_PIPE_INSTANCE for the worker. CreateFile always
    # adds FILE_READ_ATTRIBUTES to the requested access, so the worker needs it as well.
    acl = f"D:P(A;;GA;;;SY)(A;;GA;;;OW)(A;;0x00100083;;;{sid})"
    if not convert(acl, 1, C.byref(descriptor), None):
        raise C.WinError(C.get_last_error())
    try:
        attrs = Attributes(C.sizeof(Attributes), descriptor, False)
        handle = win.CreateNamedPipe(pipe_name(name), win.PIPE_ACCESS_DUPLEX | win.FILE_FLAG_OVERLAPPED |
                                     win.FILE_FLAG_FIRST_PIPE_INSTANCE, 8, 1, 128, 128, 5000, C.addressof(attrs))
    finally:
        free(descriptor)
    try:
        yield handle
    finally:
        win.CloseHandle(handle)


def complete(operation, timeout):
    try:
        if win.WaitForSingleObject(operation.event, timeout) != win.WAIT_OBJECT_0:
            raise TimeoutError("Host signer deadline reached")
    except BaseException:
        operation.cancel()
        operation.GetOverlappedResult(True)
        raise
    length, error = operation.GetOverlappedResult(True)
    if error:
        raise C.WinError(error)
    return length


def read(handle, size, timeout=5000):
    data = bytearray()
    while len(data) < size:
        operation, _ = win.ReadFile(handle, size - len(data), overlapped=True)
        count = complete(operation, timeout)
        if not count:
            raise EOFError("Host signer disconnected")
        data.extend(operation.getbuffer()[:count])
    return bytes(data)


def write(handle, data):
    operation, _ = win.WriteFile(handle, data, overlapped=True)
    if complete(operation, 5000) != len(data):
        raise OSError("Incomplete host-signing message")


@contextmanager
def identity(name, path):
    with path.open("rb") as public_file:
        data = public_file.read(8193)
    if len(data) > 8192 or len(data.strip().splitlines()) != 1:
        raise ValueError("Expected one public host key")
    public = serialization.load_ssh_public_key(data.strip())
    if not isinstance(public, Ed25519PublicKey):
        raise TypeError("An Ed25519 public host key is required")
    # SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION prevents the pipe
    # server from impersonating the network worker for access to other objects.
    handle = win.CreateFile(pipe_name(name), 0x00100003, 0, 0, win.OPEN_EXISTING,
                            win.FILE_FLAG_OVERLAPPED | 0x110000, 0)
    lock = threading.Lock()
    try:
        if read(handle, 32) != public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw):
            raise ValueError("Signer does not match the pinned public host key")
        def sign(digest):
            if len(digest) not in (32, 64):
                raise ValueError("Invalid SSH exchange hash length")
            with lock:
                write(handle, struct.pack("B", len(digest)) + digest)
                signature = read(handle, 64)
            public.verify(signature, digest)
            return signature
        yield public, sign
    finally:
        win.CloseHandle(handle)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pipe", required=True)
    parser.add_argument("--worker-sid", required=True)
    parser.add_argument("--host-key", required=True, type=Path)
    parser.add_argument("--ask-passphrase", action="store_true")
    args = parser.parse_args()
    host = runpy.run_path(str(Path(__file__).with_name("hotstone-testserver.py")))
    key = host["monitor_host_key"](args.host_key, host["read_passphrase"]() if args.ask_passphrase else None)
    with listener(args.pipe, args.worker_sid) as handle:
        print("Host signer ready", flush=True)
        complete(win.ConnectNamedPipe(handle, overlapped=True), win.INFINITE)
        write(handle, host["raw"](key.public_key()))
        while True:
            try:
                size = read(handle, 1, win.INFINITE)[0]
            except (BrokenPipeError, EOFError):
                return
            if size not in (32, 64):
                raise ValueError("Invalid host-signing request")
            write(handle, key.sign(read(handle, size)))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, TypeError) as error:
        sys.exit(str(error))
