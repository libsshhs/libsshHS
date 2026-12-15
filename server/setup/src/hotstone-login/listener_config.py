"""Configure the address, TCP port and unprivileged user for a systemd socket."""
import argparse
import ipaddress
import os
import pwd
import re
import sys
import tempfile
from pathlib import Path


def endpoint(address, port):
    ip = ipaddress.ip_address(address)
    if not 1 <= port <= 65535:
        raise ValueError("The TCP port must be in 1..65535")
    if "%" in str(ip) or ip.is_multicast:
        raise ValueError("Use a local unicast, loopback or wildcard IP address")
    return f"[{ip}]:{port}" if ip.version == 6 else f"{ip}:{port}"


def forwarding_endpoint(direction, address, port):
    ip = ipaddress.ip_address(address)
    port = int(port)
    if direction not in ("direct", "remote") or not 1 <= port <= 65535:
        raise ValueError("Choose direct or remote and a TCP port in 1..65535")
    if ip.is_unspecified or ip.is_multicast or "%" in address or (direction == "remote" and not ip.is_loopback):
        raise ValueError("Choose one destination IP for direct, or one loopback listening IP for remote")
    return (1 if direction == "direct" else 2, str(ip).encode("ascii"), port)


def atomic_file(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        tmp = Path(stream.name)
        try:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
    try:
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def configure(directory, unit, user, address, port, forward=None):
    raise RuntimeError(
        'The legacy per-user listener is retired because it bypasses transport isolation. '
        'Run hotstone-login-setup to validate and apply server.toml. '
        'Separate forwarding listeners require a future authenticated broker implementation.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--user", required=True, help="ordinary Linux account that owns the keys and shells")
    parser.add_argument("--listen", default="127.0.0.1", help="local bind IP (default 127.0.0.1)")
    parser.add_argument("--port", type=int, help="login port (default 2223), or the separate forwarding listener port")
    parser.add_argument("--forward", nargs=3, metavar=("DIRECTION", "ADDRESS", "PORT"),
                        help="configure a separate gateway or reverse-forwarding listener with one exact endpoint")
    args = parser.parse_args()
    if args.port is None:
        if args.forward:
            parser.error("Choose an unused SSH listener port using --port")
        args.port = 2223
    if os.geteuid() != 0:
        parser.error("Use sudo to configure the system socket")
    unit = f"hotstone-forward-{args.port}" if args.forward else "hotstone-login"
    listen = configure(Path("/etc/systemd/system"), unit, args.user, args.listen, args.port, args.forward)
    print(f"Configured {listen} for {args.user}. Run systemctl daemon-reload.")
    print(f"First start: systemctl enable --now {unit}.socket")
    print(f"Apply a changed endpoint: systemctl restart {unit}.socket")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, RuntimeError) as error:
        sys.exit(str(error))
