"""Enroll one Linux user and prepare their systemd SSH listener."""
import argparse
import os
import pwd
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE if (HERE / "login_keys.py").exists() else HERE.parents[1] / "client" / "login"))
from login_keys import create_file, fingerprint, generate, public_file, public_line

sys.path.insert(0, str(HERE))
from listener_config import atomic_file, endpoint


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--authorize", required=True, type=Path, help="trusted client public key")
    parser.add_argument("--host-key", type=Path, help="existing private Ed25519 host key, first setup only")
    parser.add_argument("--listen", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=2223)
    args = parser.parse_args()
    if os.getuid() == 0:
        parser.error("Run setup as the ordinary account that will own the sessions")
    listen = endpoint(args.listen, args.port)
    login_key = public_file(args.authorize)
    home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    config = home / ".config" / "hotstone-login"
    config.mkdir(parents=True, mode=0o700, exist_ok=True)
    from hotstone_logind import check_directory, configuration, private_file
    check_directory(config)
    host = config / "host_ed25519"
    if args.host_key:
        private = private_file(args.host_key)
        key = serialization.load_ssh_private_key(private, password=None)
        if not isinstance(key, Ed25519PrivateKey):
            parser.error("Use an Ed25519 host key")
        if not host.exists():
            create_file(host, private)
        elif private_file(host) != private:
            parser.error("This login service already has a different host key")
    if host.exists():
        private_key = serialization.load_ssh_private_key(private_file(host), password=None)
        if not isinstance(private_key, Ed25519PrivateKey):
            parser.error("Use an Ed25519 host key")
        server_key = private_key.public_key()
    else:
        server_key = generate(host, None)
    if public_line(server_key) == public_line(login_key):
        parser.error("The host and client need distinct key pairs")
    atomic_file(config / "host_ed25519.pub", public_line(server_key))
    atomic_file(config / "authorized_key.pub", public_line(login_key))
    configuration(config)
    print(f"Host key {fingerprint(server_key)} ({config / 'host_ed25519.pub'})")
    print(f"Authorized client {fingerprint(login_key)}")
    print(f"Listen address {listen}. Install the system socket settings with:")
    print(f"sudo hotstone-login-listen --user {pwd.getpwuid(os.getuid()).pw_name} --listen {args.listen} --port {args.port}")


if __name__ == "__main__":
    sys.path.insert(0, str(HERE))
    os.umask(0o077)
    try:
        main()
    except (ValueError, OSError, TypeError) as error:
        sys.exit(str(error))
