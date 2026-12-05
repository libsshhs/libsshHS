"""P28/P58: native Windows TCP roles, Winsock Unix sockets and the packaged adapter boundary."""
import ctypes as C
import os
import runpy
import socket
import subprocess as sp
import sys
import tempfile
from pathlib import Path

from m3_host_identity import listening
from m4_parallel_exec import ROOT, sdk
from m5_forward import bind, client_case, port


def unix_native(path):
    class Address(C.Structure):
        _fields_ = [("family", C.c_ushort), ("path", C.c_char * 108)]
    raw = os.fsencode(path)
    if len(raw) >= 108:
        raise ValueError("Winsock endpoint path exceeds 107 bytes")
    address = Address(1, raw)
    winsock = C.WinDLL("ws2_32")
    handle = C.c_size_t
    for name in ("bind", "connect"):
        getattr(winsock, name).argtypes = [handle, C.POINTER(Address), C.c_int]
    winsock.accept.argtypes = [handle,C.c_void_p,C.c_void_p]
    winsock.accept.restype = handle
    try:
        with socket.socket(1, socket.SOCK_STREAM) as listener, socket.socket(1, socket.SOCK_STREAM) as client:
            assert winsock.bind(listener.fileno(), C.byref(address), C.sizeof(address)) == 0, winsock.WSAGetLastError()
            listener.listen(1)
            assert winsock.connect(client.fileno(), C.byref(address), C.sizeof(address)) == 0, winsock.WSAGetLastError()
            fd = winsock.accept(listener.fileno(), None, None)
            assert fd != handle(-1).value, winsock.WSAGetLastError()
            with socket.socket(1, socket.SOCK_STREAM, fileno=fd) as peer:
                client.sendall(b"windows")
                assert peer.recv(64) == b"windows"
                peer.sendall(b"winsock")
                assert client.recv(64) == b"winsock"
    finally:
        path.unlink(missing_ok=True)


def main():
    assert os.name == "nt"
    with tempfile.TemporaryDirectory(prefix="hsw-", dir=ROOT/"build/m5") as tmp:
        work = Path(tmp)
        sid = sp.check_output(["powershell.exe","-NoProfile","-Command",
            "[Security.Principal.WindowsIdentity]::GetCurrent().User.Value"],text=True).strip()
        sp.run(["icacls.exe",work,"/inheritance:r","/grant:r",f"*{sid}:(OI)(CI)F"],check=True,stdout=sp.DEVNULL)
        for key in ("host", "user"):
            sp.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", work/key], check=True)
        server = sdk("server", True) / "bin"
        client = sdk("client", True)
        for remote in (False, True):
            with socket.socket() as dest:
                bind(dest, ("127.0.0.1", 0))
                ssh_port = port()
                cmd = [sys.executable, "-B", server/"hotstone-testserver.py", "--library", server/"sshhs_server.dll",
                       "--public-key", "user.pub", "--host-key", "host", "--port", str(ssh_port),
                       "--listen-tcp" if remote else "--direct-tcp", "127.0.0.1", "0" if remote else str(dest.getsockname()[1])]
                with listening(cmd, work):
                    client_case(work,False,remote,ssh_port,client/"bin/sshhs_client.dll",
                                client/"beispiel/hotstone-forward.py","hotstone",dest)
        unix_native(work/"probe")
        endpoint = runpy.run_path(str(server/"forward_endpoints.py"))["SelectedEndpoint"]
        try:
            endpoint.private_path(os.fsencode(work/"probe"))
        except OSError as exc:
            assert "unavailable" in str(exc)
        else:
            raise AssertionError("Windows sample unexpectedly claimed private Unix endpoint support")
        print("P58 Windows: native Winsock AF_UNIX private echo passed. Packaged POSIX permission adapter returned defined unavailable error.")


if __name__ == "__main__":
    main()
