"""Read-only evidence of an independent administrative access path.

A running ssh.service alone does not prove that the caller can use it.  Require
the actual authenticated sshd ancestry, an external established socket belonging
to that ancestry, a live listening socket and persistent boot activation.  The
alternative is a real local console; removal additionally needs a one-use,
short-lived consent bound to that console's still-live login session.
"""
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time

OWNER = 0
PROC = Path('/proc')
STATE = Path('/var/lib/hotstone-login')
CONSENT_NAME = 'local-removal-consent.json'
CONFIRMATION = 'REMOVE HOTSTONE WITH CONSOLE ACCESS'
CONSOLE = re.compile(r'/dev/(?:console|tty[0-9]+|ttyS[0-9]+|ttyAMA[0-9]+|hvc[0-9]+|hvsi[0-9]+|ttysclp[0-9]+)\Z')
SSHD = Path('/usr/sbin/sshd')
SSH_HELPERS = frozenset(('/usr/sbin/sshd', '/usr/lib/openssh/sshd-session', '/usr/lib/openssh/sshd-auth'))


def _process(pid):
    directory = PROC / str(pid)
    first = (directory / 'stat').read_text().rpartition(') ')[2].split()
    status = (directory / 'status').read_text()
    uids = tuple(int(value) for value in next(line for line in status.splitlines()
                 if line.startswith('Uid:')).split()[1:])
    exe = os.readlink(directory / 'exe')
    last = (directory / 'stat').read_text().rpartition(') ')[2].split()
    if len(first) < 20 or len(last) < 20 or first[19] != last[19]:
        raise PermissionError('Process changed while checking administrative access')
    return dict(pid=int(pid), parent=int(last[1]), session=int(last[3]), tty=int(last[4]),
                start=int(last[19]), state=last[0], uids=uids, executable=exe)


def _ancestry():
    result, seen, pid = [], set(), os.getpid()
    for _ in range(128):
        if pid <= 1:
            return result
        if pid in seen:
            raise PermissionError('Invalid administrative process ancestry')
        seen.add(pid)
        process = _process(pid)
        result.append(process)
        pid = process['parent']
    raise PermissionError('Administrative process ancestry is too deep')


def _properties(unit):
    result = subprocess.run(['systemctl', 'show', unit, '-p', 'LoadState', '-p', 'ActiveState',
                             '-p', 'MainPID', '-p', 'UnitFileState', '-p', 'User'],
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10,
        env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C', 'SYSTEMD_PAGER': '', 'SYSTEMD_COLORS': '0'})
    if result.returncode:
        raise RuntimeError(f'Cannot verify independent access through {unit}')
    return dict(line.split('=', 1) for line in result.stdout.splitlines() if '=' in line)


def _address(encoded):
    raw, port = encoded.split(':')
    if len(raw) not in (8, 32):
        raise ValueError('Invalid kernel TCP address')
    # /proc/net/tcp[6] writes each u32 in host byte order.
    packed = b''.join(struct.pack('=I', int(raw[index:index + 8], 16)) for index in range(0, len(raw), 8))
    address = ipaddress.ip_address(packed)
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    return address, int(port, 16)


def _tcp_sockets(pid):
    directory = PROC / str(pid)
    inodes = set()
    for fd in (directory / 'fd').iterdir():
        try:
            target = os.readlink(fd)
        except FileNotFoundError:
            continue
        match = re.fullmatch(r'socket:\[([0-9]+)\]', target)
        if match:
            inodes.add(match[1])
    result = []
    for name in ('tcp', 'tcp6'):
        try:
            lines = (directory / 'net' / name).read_text().splitlines()[1:]
        except FileNotFoundError:
            continue
        for line in lines:
            values = line.split()
            if len(values) >= 10 and values[9] in inodes:
                local, peer = _address(values[1]), _address(values[2])
                result.append({'local': local[0], 'port': local[1], 'peer': peer[0],
                               'peer_port': peer[1], 'state': values[3]})
    return result


def _local_addresses():
    # An external connection must not simply loop through ssh from the current
    # HotStone session. Link/loopback/unspecified addresses alone prove nothing.
    from setup_wizard import local_addresses
    return {item.ipv4_mapped if isinstance(item, ipaddress.IPv6Address) and item.ipv4_mapped else item
            for item in local_addresses()}


def openssh_access():
    chain = _ancestry()
    service, listener = _properties('ssh.service'), _properties('ssh.socket')
    if service.get('LoadState') != 'loaded' or service.get('ActiveState') != 'active':
        raise PermissionError('OpenSSH is not active')
    if service.get('User', '') not in ('', 'root'):
        raise PermissionError('The OpenSSH service is not the root system service')
    pid = int(service.get('MainPID', '0'))
    positions = [index for index, item in enumerate(chain) if item['pid'] == pid]
    if pid <= 1 or len(positions) != 1:
        raise PermissionError('This command was not started through the active OpenSSH service')
    index = positions[0]
    daemon = chain[index]
    if daemon['executable'] != str(SSHD) or set(daemon['uids']) != {OWNER}:
        raise PermissionError('The independent service process is not the root OpenSSH daemon')
    info = SSHD.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != OWNER or info.st_mode & 0o022:
        raise PermissionError('Untrusted OpenSSH executable')
    live_info = (PROC / str(pid) / 'exe').stat()
    if (live_info.st_dev, live_info.st_ino) != (info.st_dev, info.st_ino):
        raise PermissionError('Restart and recheck OpenSSH after its executable was replaced')
    if not (service.get('UnitFileState') == 'enabled' or
            (listener.get('LoadState') == 'loaded' and listener.get('ActiveState') == 'active'
             and listener.get('UnitFileState') == 'enabled')):
        raise PermissionError('Independent OpenSSH access must also be enabled persistently at boot')
    listens = [item for item in _tcp_sockets(pid) if item['state'] == '0A'
               and not item['local'].is_loopback]
    if not listens and listener.get('ActiveState') == 'active':
        # With ssh.socket, PID 1 may own the listening fd while sshd inherited it.
        # Only ports of the actual established OpenSSH ancestry below qualify.
        listens = [item for item in _tcp_sockets(1) if item['state'] == '0A'
                   and not item['local'].is_loopback]
    if not listens:
        raise PermissionError('No independent non-loopback OpenSSH listener can be verified')
    local = _local_addresses()
    local.update(item['local'] for item in listens if not item['local'].is_unspecified)
    for ancestor in chain[:index]:
        if ancestor['executable'] not in SSH_HELPERS:
            continue
        for connection in _tcp_sockets(ancestor['pid']):
            peer = connection['peer']
            if (connection['state'] == '01' and connection['port'] in {item['port'] for item in listens}
                    and not (peer.is_loopback or peer.is_unspecified or peer.is_multicast or peer in local)):
                # Re-read identity after proc/fd enumeration, not only before it.
                if _process(pid)['start'] != daemon['start'] or _process(ancestor['pid'])['start'] != ancestor['start']:
                    raise PermissionError('OpenSSH identity changed during access verification')
                return {'kind': 'openssh', 'main_pid': pid, 'start': daemon['start'],
                        'session_pid': ancestor['pid'], 'peer': str(peer), 'port': connection['port']}
    raise PermissionError('No external authenticated OpenSSH transport belongs to this command')


def console_access(*, require_terminal=True):
    if require_terminal and not os.isatty(0):
        raise PermissionError('A real local console is required')
    chain = _ancestry()
    for ancestor in chain:
        if ancestor['executable'].removesuffix(' (deleted)') in SSH_HELPERS:
            raise PermissionError('An SSH pseudoterminal is not a local console')
        if Path(ancestor['executable']).name.startswith('python'):
            arguments = (PROC / str(ancestor['pid']) / 'cmdline').read_bytes().split(b'\0')
            if any(Path(os.fsdecode(value)).name in ('login_server.py', 'hotstone_logind.py',
                                                    'transport_worker.py', 'session_runner.py') for value in arguments):
                raise PermissionError('A HotStone session is not a local console')
    # sudo may allocate its own /dev/pts pseudoterminal even on a physical
    # console. Follow the real ancestry to its unchanged local console session;
    # never accept pts alone or an sshd launched from a console as console proof.
    for ancestor in chain:
        descriptor = PROC / str(ancestor['pid']) / 'fd/0'
        try:
            path = os.readlink(descriptor)
            if not CONSOLE.fullmatch(path):
                continue
            current, named = descriptor.stat(), os.stat(path, follow_symlinks=False)
            if (not stat.S_ISCHR(current.st_mode) or not stat.S_ISCHR(named.st_mode)
                    or current.st_rdev != named.st_rdev or ancestor['tty'] != current.st_rdev):
                continue
            session = _process(ancestor['session'])
            if session['tty'] != current.st_rdev or session['state'] == 'Z':
                continue
            return {'kind': 'console', 'session': session['pid'], 'session_start': session['start'],
                    'console': path, 'device': current.st_rdev}
        except FileNotFoundError:
            continue
    raise PermissionError('No real local console belongs to this process ancestry')


def _state_directory():
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = STATE.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != OWNER or info.st_mode & 0o077:
        raise PermissionError('Untrusted local-removal consent directory')


def _write_consent(value):
    _state_directory()
    with tempfile.NamedTemporaryFile(dir=STATE, prefix='.removal-', delete=False) as stream:
        temporary = Path(stream.name)
        try:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(json.dumps(value, sort_keys=True).encode() + b'\n')
            stream.flush()
            os.fsync(stream.fileno())
            os.replace(temporary, STATE / CONSENT_NAME)
            directory = os.open(STATE, os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            temporary.unlink(missing_ok=True)


def _safe_print(value):
    try:
        print(value, flush=True)
    except OSError:
        pass


def authorize_local_removal():
    if os.geteuid() != OWNER:
        raise PermissionError('Local removal consent requires root')
    evidence = console_access()
    _safe_print('HotStone-Entfernung kann den letzten Fernzugang abschalten. '
                'Bleibe an dieser lokalen Konsole. / Removing HotStone can disable the last remote access. '
                'Stay at this local console.')
    _safe_print('Zur einmaligen Freigabe innerhalb von fünf Minuten genau eingeben / Type exactly for one removal within five minutes:')
    _safe_print(CONFIRMATION)
    answer = sys.stdin.readline(256)
    if answer.rstrip('\r\n') != CONFIRMATION:
        raise PermissionError('Local removal was not explicitly authorized')
    # Recheck after the interactive boundary; no redirected stdin or switched TTY.
    if console_access() != evidence:
        raise PermissionError('The local console changed during confirmation')
    value = {'schema': 1, **evidence, 'boot': (PROC / 'sys/kernel/random/boot_id').read_text().strip(),
             'expires': time.monotonic_ns() + 300_000_000_000}
    _write_consent(value)
    _safe_print('Einmalige lokale Freigabe gesetzt. Führe die Paketentfernung innerhalb von fünf Minuten in derselben Konsolensitzung aus. '
                'One local removal authorized; run it in this same console session within five minutes.')
    return evidence


def _consume_consent():
    _state_directory()
    path = STATE / CONSENT_NAME
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != OWNER or info.st_nlink != 1 or info.st_mode & 0o077):
            raise PermissionError('Untrusted local-removal consent')
        data = stream.read(16385)
    if len(data) > 16384:
        raise ValueError('Oversized local-removal consent')
    value = json.loads(data)
    if (not isinstance(value, dict) or value.get('schema') != 1 or value.get('kind') != 'console'
            or type(value.get('session')) is not int or type(value.get('session_start')) is not int
            or type(value.get('expires')) is not int or type(value.get('device')) is not int
            or not isinstance(value.get('console'), str) or not CONSOLE.fullmatch(value['console'])
            or value.get('boot') != (PROC / 'sys/kernel/random/boot_id').read_text().strip()
            or not time.monotonic_ns() < value['expires'] <= time.monotonic_ns() + 300_000_000_000):
        raise PermissionError('Local removal consent is expired or belongs to another console')
    session = _process(value['session'])
    if session['start'] != value['session_start'] or session['tty'] != value['device'] or session['state'] == 'Z':
        raise PermissionError('The authorized console session is no longer live')
    current = console_access(require_terminal=False)
    if any(current[name] != value[name] for name in ('session', 'session_start', 'console', 'device')):
        raise PermissionError('Local removal consent belongs to another console ancestry')
    path.unlink()
    return {'kind': 'local-consent', 'session': value['session'], 'console': value['console']}


def require_independent_access(action='migration'):
    if os.geteuid() != OWNER:
        raise PermissionError('Independent administrative access must be checked as root')
    try:
        return openssh_access()
    except (OSError, RuntimeError, ValueError, StopIteration, IndexError, subprocess.SubprocessError):
        pass
    try:
        return _consume_consent() if action == 'removal' else console_access()
    except (OSError, RuntimeError, ValueError, StopIteration, IndexError):
        pass
    raise PermissionError('Kein unabhängiger Administrationszugang nachgewiesen. '
        'Use a fresh external OpenSSH session with an active listener and persistent autostart, '
        'or a real local console. Re-enable OpenSSH on a free port, for example with '
        'sudo systemctl enable --now ssh.service, then open a separate external SSH connection. '
        'If HotStone already uses that port, adjust the OpenSSH port first or use the console. '
        'Before removal at the console run: '
        'sudo hotstone-login-setup --authorize-local-removal. '
        'This one-use consent expires after five minutes and is usable only by a '
        'command started from the same real console session. '
        'Cron, configuration-management agents and HotStone sessions are not '
        'authorized merely because ssh.service is running; execute the change '
        'through the verified external OpenSSH connection or that console. '
        'HotStone will not stop its current access path automatically.')
