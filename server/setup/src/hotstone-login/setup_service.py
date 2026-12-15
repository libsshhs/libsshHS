"""Verified service readiness and transactional, connection-preserving reloads."""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import time

from server_keys import trusted_file
from setup_config import ACTIVE
from setup_system import ctl

SERVICE = 'hotstone-login.service'
STATUS = Path('/run/hotstone-login/listener-status.json')
BOOT = Path('/proc/sys/kernel/random/boot_id')
PROC = Path('/proc')


def _process(pid):
    raw = (PROC / str(pid) / 'stat').read_text()
    fields = raw[raw.rfind(')') + 2:].split()
    if len(fields) < 20 or fields[0] in ('Z', 'X'):
        raise PermissionError('The HotStone supervisor is no longer live')
    status = (PROC / str(pid) / 'status').read_text()
    uid = next((line.split()[1:] for line in status.splitlines() if line.startswith('Uid:')), [])
    if len(uid) != 4 or any(value != '0' for value in uid):
        raise PermissionError('The HotStone supervisor identity is not root')
    return int(fields[19])


def _status(*, require_active=True):
    value = json.loads(trusted_file(STATUS, private=True))
    if (not isinstance(value, dict) or type(value.get('schema')) is not int or value.get('schema') != 1
            or type(value.get('pid')) is not int or value['pid'] <= 0
            or type(value.get('start_ticks')) is not int or value['start_ticks'] < 0
            or type(value.get('reload_seq')) is not int or value['reload_seq'] < 0
            or type(value.get('port')) is not int or not 1 <= value['port'] <= 65535
            or not isinstance(value.get('address'), str)
            or not isinstance(value.get('config_sha256'), str)
            or len(value['config_sha256']) != 64
            or value.get('boot') != BOOT.read_text().strip()):
        raise PermissionError('Invalid or stale HotStone listener status')
    int(value['config_sha256'], 16)
    ipaddress.ip_address(value['address'])
    if int(ctl('show', '--property=MainPID', '--value', SERVICE)) != value['pid']:
        raise PermissionError('The HotStone listener status belongs to another process')
    if _process(value['pid']) != value['start_ticks']:
        raise PermissionError('The HotStone supervisor process identity changed')
    if require_active and ctl('is-active', SERVICE, check=False) != 'active':
        raise RuntimeError('The HotStone service is not active')
    return value


def read_status(settings=None, require_active=True):
    """Verify live process identity and the exact active configuration bytes."""
    value = _status(require_active=require_active)
    if value.get('reload_error') is not None:
        raise RuntimeError('The last HotStone listener reload failed: ' + str(value['reload_error']))
    expected = hashlib.sha256(trusted_file(ACTIVE, private=True)).hexdigest()
    if value['config_sha256'] != expected:
        raise RuntimeError('The running HotStone listener has not accepted the active configuration')
    if settings is not None and (ipaddress.ip_address(value['address']) != ipaddress.ip_address(settings.address)
                                 or value['port'] != settings.port):
        raise RuntimeError('The HotStone listener endpoint does not match the reviewed settings')
    return value


def managed_status():
    """None means legacy/inactive/unknown and must not be used as reload proof."""
    try:
        return read_status()
    except (OSError, ValueError, KeyError, TypeError, PermissionError, RuntimeError):
        return None


def _wait(settings, expected, *, previous=None, timeout=15):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            value = _status()
            if previous is not None:
                if (value['pid'], value['start_ticks']) != (previous['pid'], previous['start_ticks']):
                    raise PermissionError('The supervisor restarted during a connection-preserving reload')
                if value['reload_seq'] <= previous['reload_seq']:
                    time.sleep(.05)
                    continue
            if value.get('attempted_config_sha256') == expected and value.get('reload_error'):
                raise RuntimeError('HotStone rejected the new configuration: ' + str(value['reload_error']))
            if value['config_sha256'] == expected and value.get('reload_error') is None:
                return read_status(settings)
            last = 'configuration acceptance is pending'
        except (FileNotFoundError, ProcessLookupError, json.JSONDecodeError) as error:
            last = str(error)
        except PermissionError as error:
            if previous is not None:
                raise
            # RuntimeDirectory is preserved across a restart. Its old status
            # is never accepted, but give the new process time to replace it.
            last = str(error)
        time.sleep(.05)
    raise TimeoutError('HotStone listener readiness was not confirmed: ' + str(last))


def reload(settings):
    """ACTIVE has already been atomically written; signal only the live main PID."""
    before = _status()
    expected = hashlib.sha256(trusted_file(ACTIVE, private=True)).hexdigest()
    ctl('kill', '--kill-whom=main', '--signal=SIGHUP', SERVICE)
    return _wait(settings, expected, previous=before)


def start(settings):
    expected = hashlib.sha256(trusted_file(ACTIVE, private=True)).hexdigest()
    ctl('reset-failed', SERVICE, check=False)
    ctl('start', SERVICE)
    return _wait(settings, expected)
