"""Root-only authenticated connection provenance for the two-login handover.

The privileged PAM monitor publishes a record after authentication, before it
releases the user process. Records identify the SSH connection, not its channels.
Readers bind that record to a live privileged ancestor and the current service
invocation. Environment variables and user-writable process arguments are not
authentication evidence.
"""
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import stat
import time

DIRECTORY = Path('/run/hotstone-login/sessions')
PROC = Path('/proc')
_ROOT = Path('/')
_OWNER = 0
_HEX = re.compile(r'[a-f0-9]{32}')
_BOOT = re.compile(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}')
_FIELDS = {'connection', 'user', 'uid', 'peer', 'boot', 'usec', 'invocation', 'pid', 'start_ticks'}


def _process(pid, proc_root):
    if type(pid) is not int or pid <= 1:
        raise ValueError('Invalid authenticated session PID')
    text = (proc_root / str(pid) / 'stat').read_text()
    head, separator, tail = text.rpartition(') ')
    fields = tail.split()
    if (not separator or not head.startswith(str(pid) + ' (') or len(fields) <= 19
            or fields[0] in ('Z', 'X', 'x')):
        raise PermissionError('Authenticated session process is not live')
    parent, ticks = int(fields[1]), int(fields[19])
    if parent < 0 or ticks <= 0:
        raise PermissionError('Invalid authenticated session process identity')
    return {'pid': pid, 'ppid': parent, 'start_ticks': ticks}


def start_ticks(pid):
    return _process(pid, PROC)['start_ticks']


def _root_process(pid, proc_root):
    before = _process(pid, proc_root)
    fields = (proc_root / str(pid) / 'status').read_text().splitlines()
    uid = next((line.split()[1:] for line in fields if line.startswith('Uid:')), [])
    if uid != ['0'] * 4 or _process(pid, proc_root) != before:
        raise PermissionError('Session monitor identity changed')
    return before


def _directories(path, *, private=False):
    # Every parent must be an actual root-owned directory. A symlink or writable
    # ancestor would let another account replace a root-looking evidence file.
    path = Path(path)
    path.relative_to(_ROOT)
    for parent in (path, *path.parents):
        info = parent.lstat()
        forbidden = 0o077 if private and parent == path else 0o022
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != _OWNER
                or info.st_mode & forbidden):
            raise PermissionError('Untrusted session evidence directory')
        if parent == _ROOT:
            return
    raise PermissionError('Session evidence is outside the trusted filesystem')


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate authenticated session evidence field')
        result[key] = value
    return result


def _validate(value, proc_root):
    if not isinstance(value, dict) or set(value) != _FIELDS:
        raise ValueError('Invalid authenticated session evidence fields')
    for name in ('connection', 'invocation'):
        if not isinstance(value[name], str) or not _HEX.fullmatch(value[name]) or value[name] == '0' * 32:
            raise ValueError('Invalid authenticated session ' + name)
    if (not isinstance(value['user'], str)
            or not re.fullmatch(r'[a-zA-Z_][a-zA-Z_0-9.-]*[$]?', value['user'])
            or value['user'] == 'root' or len(value['user']) > 256):
        raise ValueError('Invalid authenticated session username')
    for name, minimum, maximum in (('uid', 1, 2**32 - 2), ('pid', 2, 2**31 - 1),
                                    ('start_ticks', 1, 2**63 - 1), ('usec', 1, 2**63 - 1)):
        if type(value[name]) is not int or not minimum <= value[name] <= maximum:
            raise ValueError('Invalid authenticated session ' + name)
    if (not isinstance(value['boot'], str) or not _BOOT.fullmatch(value['boot'])
            or value['boot'] != (proc_root / 'sys/kernel/random/boot_id').read_text().strip()):
        raise PermissionError('Authenticated session belongs to another boot')
    if value['usec'] > time.monotonic_ns() // 1000:
        raise PermissionError('Authenticated session timestamp is in the future')
    if (not isinstance(value['peer'], str) or '%' in value['peer']
            or str(ipaddress.ip_address(value['peer'])) != value['peer']):
        raise ValueError('Invalid authenticated session peer')


def publish(spec):
    if os.geteuid() != 0:
        raise PermissionError('Authenticated session evidence must be root-owned')
    # systemd creates the private runtime directory. Do not manufacture a
    # replacement underneath a user-controlled or symlinked parent.
    _directories(DIRECTORY.parent, private=True)
    DIRECTORY.mkdir(mode=0o700, exist_ok=True)
    _directories(DIRECTORY, private=True)
    pid = os.getpid()
    process = _root_process(pid, PROC)
    value = {key: spec[key] for key in ('connection', 'user', 'uid', 'peer', 'boot', 'usec', 'invocation')}
    value.update(pid=pid, start_ticks=process['start_ticks'])
    _validate(value, PROC)
    path = DIRECTORY / (str(pid) + '.json')
    from setup_system import save
    save(path, value)
    return path


def read(pid, *, proc_root=None):
    proc_root = PROC if proc_root is None else Path(proc_root)
    if type(pid) is not int or pid <= 1:
        raise ValueError('Invalid authenticated session PID')
    _directories(DIRECTORY, private=True)
    path = DIRECTORY / (str(pid) + '.json')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != _OWNER or info.st_mode & 0o077
                or info.st_nlink != 1):
            raise PermissionError('Untrusted authenticated session evidence')
        data = stream.read(8193)
    if len(data) > 8192:
        raise ValueError('Session evidence too large')
    value = json.loads(data, object_pairs_hook=_unique_pairs)
    _validate(value, proc_root)
    process = _root_process(pid, proc_root)
    if value['pid'] != pid or value['start_ticks'] != process['start_ticks']:
        raise PermissionError('Stale authenticated session evidence')
    return value


def authenticated_ancestor(service, *, pid=None, proc_root=None, user=None):
    """Return the caller's verified connection record, or no authenticated proof.

    ``service`` is the current systemctl show result for hotstone-login.service.
    Test-only process roots are Python parameters, never environment/CLI inputs.
    """
    proc_root = PROC if proc_root is None else Path(proc_root)
    invocation = service.get('InvocationID', '')
    main = service.get('MainPID', '')
    if (service.get('LoadState') != 'loaded' or service.get('ActiveState') != 'active'
            or service.get('User') != 'root' or not isinstance(invocation, str)
            or not _HEX.fullmatch(invocation) or invocation == '0' * 32
            or not isinstance(main, str) or not re.fullmatch(r'[1-9][0-9]*', main)):
        return None
    main_pid = int(main)
    if main_pid <= 1:
        return None
    main_process = _root_process(main_pid, proc_root)
    pid = os.getpid() if pid is None else pid
    ancestry, visited = [], set()
    for _ in range(64):
        if pid <= 1 or pid in visited:
            return None
        visited.add(pid)
        process = _process(pid, proc_root)
        ancestry.append(process)
        if pid == main_pid:
            break
        pid = process['ppid']
    else:
        return None
    for process in ancestry[:-1]:
        try:
            record = read(process['pid'], proc_root=proc_root)
        except FileNotFoundError:
            continue
        if (record['start_ticks'] != process['start_ticks'] or record['invocation'] != invocation
                or (user is not None and record['user'] != user)):
            raise PermissionError('Authenticated session provenance does not match the caller')
        account = pwd.getpwnam(record['user'])
        if account.pw_name != record['user'] or account.pw_uid != record['uid']:
            raise PermissionError('Authenticated session account identity changed')
        # Recheck the entire path to the live supervisor before granting proof;
        # PID reuse, reparenting, or a concurrent monitor exit fails closed.
        if (_root_process(main_pid, proc_root) != main_process
                or any(_process(item['pid'], proc_root) != item for item in ancestry)
                or read(process['pid'], proc_root=proc_root) != record):
            raise PermissionError('Authenticated session ancestry changed')
        return record
    return None
