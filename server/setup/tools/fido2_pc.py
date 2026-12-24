"""Single-use Windows OpenSSH to real Linux HotStone broker, local loopback only."""
import os
from pathlib import Path
import pwd
import socket
import subprocess as sp
import sys
import tempfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
sys.path.insert(0, str(Path(__file__).resolve().parent))
from build import ROOT, NATIVE, NATIVE_SHA, sha

sys.path.insert(0, str(ROOT / 'src/hotstone-login'))
from login_keys import login_public, check_login_mode, public_line
from login_server import serve_connection
from setup_config import Settings


def main():
    if not os.getuid():
        raise PermissionError("Use an unprivileged WSL account")
    login = login_public(sys.stdin.buffer.readline(2048))
    check_login_mode(login, True)
    deb = ROOT / 'vendor' / NATIVE
    if sha(deb) != NATIVE_SHA:
        raise ValueError("Check the native package")
    # No account shell or SFTP. A successful exec can only run /usr/bin/true.
    record = pwd.getpwuid(os.getuid())
    host = Ed25519PrivateKey.generate()
    with tempfile.TemporaryDirectory() as name, socket.socket() as sock:
        temp = Path(name)
        account = pwd.struct_passwd((*record[:-2], name, '/usr/bin/true'))
        sp.run(['dpkg-deb', '-x', deb, temp], check=True)
        library = next(temp.glob('usr/lib/*/libsshhs_server.so.1'))
        sock.bind(('127.0.0.1', 0))
        sock.listen(1)
        sock.settimeout(120)
        port = sock.getsockname()[1]
        settings = Settings(account.pw_name, '127.0.0.1', port, temp / 'unused', sftp=False,
                            banner='', require_fido2=True, auth_timeout=120, max_channels=1)
        print(port, account.pw_name, public_line(host.public_key()).split()[1].decode(), flush=True)
        conn, _ = sock.accept()
        sock.close()
        with conn:
            return 0 if serve_connection(conn, settings, library,
                                         test_identity=(host, login, account, temp)) else 1


if __name__ == '__main__':
    sys.exit(main())
