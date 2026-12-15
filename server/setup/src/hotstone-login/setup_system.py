"""Root-owned installation state and systemd operations."""
import fcntl
import json
import os
from pathlib import Path
import subprocess as sp
import tempfile
from setup_runtime import run
from setup_i18n import tr


def write(path, data, mode=0o644):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        temp = Path(stream.name)
        try:
            stream.write(data)
            stream.flush()
            os.fchmod(stream.fileno(), mode)
            os.fsync(stream.fileno())
        except BaseException:
            temp.unlink(missing_ok=True)
            raise
    try:
        temp.replace(path)
        fd = os.open(path.parent, os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        temp.unlink(missing_ok=True)


def save(path, value):
    write(path, json.dumps(value).encode(), 0o600)


def lock():
    stream = open("/run/hotstone-login-setup.lock", "a")
    try:
        fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        stream.close()
        raise RuntimeError(tr("Ein anderes HotStone-Setup läuft bereits. Warte, bis es fertig ist.", "Another HotStone setup is running. Wait for it to finish.")) from None
    return stream


def ctl(*args, check=True):
    result = run(["systemctl", *args], text=True, capture_output=True, timeout=60)
    if check and result.returncode:
        raise RuntimeError(f"systemctl {' '.join(args)}: {result.stderr.strip() or result.stdout.strip()}")
    return result.stdout.strip()


def unit_state(unit):
    enabled = ctl("is-enabled", unit, check=False)
    active = ctl("is-active", unit, check=False)
    if active in ("activating", "deactivating", "reloading"):
        raise RuntimeError(tr(f"{unit} wechselt gerade seinen Zustand. Bitte gleich erneut versuchen.", f"{unit} is changing state. Try again shortly."))
    return {"enabled": enabled, "active": active == "active"}


def restore_unit(unit, before):
    now = unit_state(unit)
    if now["enabled"] != before["enabled"]:
        if now["enabled"] in ("enabled", "enabled-runtime"):
            ctl("disable", *(["--runtime"] if now["enabled"] == "enabled-runtime" else []), unit)
        if before["enabled"] in ("enabled", "enabled-runtime"):
            ctl("enable", *(["--runtime"] if before["enabled"] == "enabled-runtime" else []), unit)
    if now["active"] != before["active"]:
        if before["active"]:
            ctl("reset-failed", unit, check=False)
        ctl("start" if before["active"] else "stop", unit)
