"""Reloadable root listener: one owner, bounded admission, immutable child settings.

Existing brokers are retained across reloads. Only a deliberate service stop
ends them. A failed bind, parse or child start never stops unrelated connections.
"""
import errno
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import secrets
import selectors
import signal
import socket
import stat
import subprocess
import sys
import time

from admission import Admission, administrator_peer, source_bucket, source_key
from preauth import IDENTIFICATION, INITIAL_TIMEOUT, MAX_PREFIX, QUEUE_TIMEOUT, ready
from server_keys import trusted_file
from runtime_identity import CodeIdentity, RuntimeLease
from setup_config import Settings, connection_limits, effective_settings

STATUS = Path('/run/hotstone-login/listener-status.json')
BROKER = Path(__file__).with_name('login_server.py')
MAX_CONFIG_BYTES = 16384
# Linux UAPI values (linux/fcntl.h); some Python builds expose fcntl() but
# omit these named constants. The kernel still enforces the same seal ABI.
ADD_SEALS = getattr(fcntl, 'F_ADD_SEALS', 1033)
GET_SEALS = getattr(fcntl, 'F_GET_SEALS', 1034)
SNAPSHOT_SEALS = 0x0001 | 0x0002 | 0x0004 | 0x0008
LISTENER = 'listener'


def log(event, **fields):
    # Losing a diagnostic destination must not tear down the listener.
    try:
        print(json.dumps({'event': event, **fields}, ensure_ascii=True, separators=(',', ':')),
              file=sys.stderr, flush=True)
    except OSError:
        pass


def snapshot_fd(value, *, maximum=MAX_CONFIG_BYTES):
    """A broker must never re-open mutable ACTIVE after accepting a connection."""
    if not isinstance(value, bytes) or not 0 < len(value) <= maximum:
        raise ValueError('Invalid broker configuration snapshot')
    fd = os.memfd_create('hotstone-settings', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    try:
        with os.fdopen(os.dup(fd), 'wb') as stream:
            stream.write(value)
            stream.flush()
        os.lseek(fd, 0, os.SEEK_SET)
        fcntl.fcntl(fd, ADD_SEALS, SNAPSHOT_SEALS)
        return fd
    except BaseException:
        os.close(fd)
        raise


def read_snapshot(fd, *, owner=0, maximum=MAX_CONFIG_BYTES):
    """Read an inherited immutable snapshot; only the root broker CLI uses it."""
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner
                or not 0 < info.st_size <= maximum
                or fcntl.fcntl(stream.fileno(), GET_SEALS) & SNAPSHOT_SEALS != SNAPSHOT_SEALS):
            raise PermissionError('Untrusted broker configuration snapshot')
        stream.seek(0)
        value = stream.read(maximum + 1)
    if len(value) > maximum:
        raise ValueError('Broker snapshot is too large')
    return value


def process_identity():
    # starttime is field 22; the command in parentheses may itself contain spaces.
    start = int(Path('/proc/self/stat').read_text().rpartition(') ')[2].split()[19])
    return {'pid': os.getpid(), 'start_ticks': start,
            'boot': Path('/proc/sys/kernel/random/boot_id').read_text().strip()}


def _status_directory(path, owner):
    for parent in (path.parent, *path.parent.parents):
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != owner or info.st_mode & 0o022:
            raise PermissionError('Untrusted listener status directory')
    if path.parent.stat().st_mode & 0o077:
        raise PermissionError('Listener status directory must be private')


def write_status(path, value, *, owner=0):
    """Publish one complete, root-private acknowledgment using atomic rename."""
    path = Path(path)
    _status_directory(path, owner)
    try:
        info = path.lstat()
    except FileNotFoundError:
        pass
    else:
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner
                or info.st_mode & 0o077 or info.st_nlink != 1):
            raise PermissionError('Untrusted listener status file')
    data = json.dumps(value, sort_keys=True, separators=(',', ':')).encode() + b'\n'
    temporary = path.with_name('.listener-status-' + secrets.token_hex(16))
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def endpoint(settings):
    return ipaddress.ip_address(settings.address), settings.port


def broker_config(settings):
    value = settings.dump()
    if len(value) > MAX_CONFIG_BYTES:
        raise ValueError('Canonical broker configuration exceeds its snapshot limit')
    return value


def open_listener(settings):
    address, port = endpoint(settings)
    listener = socket.socket(socket.AF_INET6 if address.version == 6 else socket.AF_INET, socket.SOCK_STREAM)
    try:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if address.version == 6:
            # Preserve the old Debian socket's dual-stack wildcard behavior.
            # source_key() canonicalizes IPv4-mapped peers before admission.
            listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        listener.bind((str(address), port))
        listener.listen(128)
        listener.setblocking(False)
        return listener
    except BaseException:
        listener.close()
        raise


def _close(fd):
    if fd is not None:
        try:
            os.close(fd)
        except OSError as error:
            if error.errno != errno.EBADF:
                raise


def _stop_spawn(process):
    """Only a new, locally failed spawn is affected, never existing children."""
    if process is None:
        return
    try:
        process.terminate()
        process.wait(timeout=1)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()
    except ProcessLookupError:
        pass


class ListenerSupervisor:
    def __init__(self, args, config_bytes, *, listener=None, managed=True, status_path=STATUS):
        self.args = args
        self.managed = managed
        self.status_path = Path(status_path)
        self.config_bytes = config_bytes
        self.requested = Settings.from_bytes(config_bytes)
        self.settings = effective_settings(self.requested)
        self.broker_config = broker_config(self.settings)
        self.admin_networks = tuple(ipaddress.ip_network(entry) for entry in self.settings.admin_networks)
        self.gate = Admission(self.settings.max_startups, self.settings.max_startups_per_source,
                              self.settings.max_connections, maximum_handshakes=self.settings.max_handshakes,
                              reserved=2 if self.admin_networks else 0,
                              source_ipv6_prefix_length=self.settings.source_ipv6_prefix_length)
        self.children = {}
        self.preflights = {}
        self.preflight_sequence = 0
        self.reload_seq = 0
        self.identity = process_identity()
        self.running = True
        self.reload_pending = False
        self.selector = selectors.DefaultSelector()
        self.listener = None
        self.code_lease = None
        try:
            if os.geteuid() == 0:
                self.code_lease = RuntimeLease.acquire()
            self.code_identity = CodeIdentity(Path(__file__).parent, self.args.library)
            self.listener = open_listener(self.settings) if listener is None else listener
            self.listener.setblocking(False)
            self.selector.register(self.listener, selectors.EVENT_READ, LISTENER)
            self._log_limits()
        except BaseException:
            if self.listener is not None:
                self.listener.close()
            self.selector.close()
            if self.code_lease is not None:
                self.code_lease.close()
            raise

    def _value(self, *, candidate=None, config_bytes=None, error=None, attempted=None):
        requested = self.requested if candidate is None else candidate
        selected = effective_settings(requested)
        data = self.config_bytes if config_bytes is None else config_bytes
        digest = hashlib.sha256(data).hexdigest()
        return {'schema': 1, **self.identity, 'mode': 'managed',
                'config_sha256': digest, 'address': selected.address, 'port': selected.port,
                'reload_seq': self.reload_seq, 'code_sha256': self.code_identity.sha256,
                'attempted_config_sha256': attempted if error is not None else (attempted or digest),
                'reload_error': error, 'requested_limits': connection_limits(requested),
                'effective_limits': connection_limits(selected),
                'admin_networks': list(selected.admin_networks),
                'source_ipv6_prefix_length': selected.source_ipv6_prefix_length,
                'reserved_admin_slots': 2 if selected.admin_networks else 0,
                'updated_monotonic_ns': time.monotonic_ns()}

    def _publish(self, **kwargs):
        write_status(self.status_path, self._value(**kwargs))

    def _log_limits(self):
        requested, effective = connection_limits(self.requested), connection_limits(self.settings)
        if requested != effective:
            log('resource_limits_capped', requested=requested, effective=effective)

    def reload(self):
        """Bind first, acknowledge atomically, then retire only the old listener."""
        if not self.managed:
            return False
        self.reload_seq += 1
        candidate_listener = None
        registered = False
        attempted = None
        try:
            data = trusted_file(self.args.settings, private=True)
            attempted = hashlib.sha256(data).hexdigest()
            candidate = Settings.from_bytes(data)
            selected = effective_settings(candidate)
            candidate_broker_config = broker_config(selected)
            if endpoint(selected) != endpoint(self.settings):
                candidate_listener = open_listener(selected)
                self.selector.register(candidate_listener, selectors.EVENT_READ, LISTENER)
                registered = True
            # Nothing visible to existing clients changes if publication fails.
            self._publish(candidate=candidate, config_bytes=data, attempted=attempted)
        except Exception as error:
            if registered:
                self.selector.unregister(candidate_listener)
            if candidate_listener is not None:
                candidate_listener.close()
            detail = type(error).__name__ + ': ' + str(error)[:256]
            try:
                self._publish(error=detail, attempted=attempted)
            except Exception as status_error:
                log('listener_status_error', reason=type(status_error).__name__)
            log('listener_reload_failed', detail=detail, reload_seq=self.reload_seq)
            return False
        old_listener = self.listener
        self.requested, self.settings, self.config_bytes = candidate, selected, data
        self.broker_config = candidate_broker_config
        self.gate.configure(selected.max_startups, selected.max_startups_per_source, selected.max_connections,
                            selected.max_handshakes, reserved=2 if selected.admin_networks else 0)
        self.admin_networks = tuple(ipaddress.ip_network(entry) for entry in selected.admin_networks)
        previous_prefix = self.gate.source_ipv6_prefix_length
        discarded = self.gate.reclassify(self.admin_networks, selected.source_ipv6_prefix_length)
        for ident, record in self.preflights.items():
            record['source'] = self.gate.pending[ident]
        if previous_prefix != selected.source_ipv6_prefix_length:
            log('source_ipv6_prefix_reconfigured', previous=previous_prefix,
                current=selected.source_ipv6_prefix_length, discarded_ipv6_penalty_groups=discarded)
        if candidate_listener is not None:
            self.listener = candidate_listener
            self.selector.unregister(old_listener)
            old_listener.close()
        self._log_limits()
        log('listener_reloaded', address=selected.address, port=selected.port, reload_seq=self.reload_seq)
        return True

    def accept(self):
        try:
            conn, address = self.listener.accept()
        except BlockingIOError:
            return
        except OSError as error:
            log('connection_rejected', reason='accept_failed', detail=str(error))
            return
        trusted = administrator_peer(address[0], self.admin_networks)
        source = source_bucket(address[0], trusted, self.settings.source_ipv6_prefix_length)
        allowed, reason = self.gate.allow(source, trusted=trusted)
        if not allowed and reason == 'preauth_limit':
            # Unidentified silent sockets cannot reserve the entire cheap pool.
            # A fresh source may replace the oldest incomplete peer; never
            # evict a complete KEXINIT, broker or authenticated connection.
            victim = next((ident for ident, record in self.preflights.items()
                           if not record['ready'] and record['source'] != source), None)
            if victim is not None:
                self._drop_preflight(victim, 'preflight_capacity_reclaimed', penalize=False)
                allowed, reason = self.gate.allow(source, trusted=trusted)
        if not allowed:
            conn.close()
            log('connection_rejected', source=address[0], reason=reason)
            return
        self.preflight_sequence += 1
        ident = ('preflight', self.preflight_sequence)
        try:
            conn.setblocking(False)
            # Keep TCP receive-buffer autotuning enabled for the same socket's
            # eventual session. SO_RCVBUF would lock its size beyond preflight;
            # bound this stage with MAX_PREFIX, admission limits and deadlines.
            self.selector.register(conn, selectors.EVENT_READ | selectors.EVENT_WRITE, ident)
            self.preflights[ident] = {'socket': conn, 'source': source, 'peer': address[0],
                'prefix': bytearray(), 'sent': 0, 'ready': False, 'identified': False, 'registered': True,
                'deadline': time.monotonic() + INITIAL_TIMEOUT}
            self.gate.stage(ident, source, trusted=trusted, peer=address[0])
        except Exception as error:
            conn.close()
            log('connection_rejected', source=address[0], reason='preflight_start_failed', detail=str(error)[:256])

    def _drop_preflight(self, ident, reason, *, penalize=True):
        record = self.preflights.pop(ident, None)
        if record is None:
            return
        if record['registered']:
            self.selector.unregister(record['socket'])
        record['socket'].close()
        self.gate.end(ident, penalize=penalize)
        log('connection_rejected', source=record['peer'], reason=reason)

    def _preflight_event(self, ident, mask):
        record = self.preflights.get(ident)
        if record is None:
            return
        conn = record['socket']
        try:
            if mask & selectors.EVENT_WRITE and record['sent'] < len(IDENTIFICATION):
                record['sent'] += conn.send(IDENTIFICATION[record['sent']:])
            if mask & selectors.EVENT_READ and not record['ready']:
                data = conn.recv(MAX_PREFIX - len(record['prefix']))
                if not data:
                    self._drop_preflight(ident, 'preflight_peer_closed')
                    return
                record['prefix'].extend(data)
                prefix_ready = ready(record['prefix'])
                # Only successful framing validation may mark a complete
                # identification. Invalid identifications/packets still fail
                # immediately and retain their existing source penalty.
                record['identified'] = b'\n' in record['prefix']
                if prefix_ready:
                    record['ready'] = True
                    record['deadline'] = time.monotonic() + QUEUE_TIMEOUT
                elif len(record['prefix']) >= MAX_PREFIX:
                    raise ValueError('Preauthentication prefix exceeds its limit')
            events = (0 if record['ready'] else selectors.EVENT_READ)
            if record['sent'] < len(IDENTIFICATION):
                events |= selectors.EVENT_WRITE
            if events:
                self.selector.modify(conn, events, ident)
            else:
                self.selector.unregister(conn)
                record['registered'] = False
        except BlockingIOError:
            return
        except (OSError, ValueError) as error:
            self._drop_preflight(ident, 'invalid_preauthentication:' + type(error).__name__)

    def _promote_ready(self):
        # Insertion order plus one active handshake/source prevents four slow
        # peers from occupying all eight expensive workers. Queued peers never
        # delay a different source with a free worker slot.
        for ident, record in list(self.preflights.items()):
            if (not record['ready'] or record['sent'] != len(IDENTIFICATION)
                    or not self.gate.can_promote(record['source'], trusted=ident in self.gate.trusted)):
                continue
            self._spawn(ident, record)

    def _spawn(self, ident, record):
        conn = record['socket']
        read_fd = write_fd = config_fd = prefix_fd = None
        process = None
        registered = False
        try:
            self.code_identity.verify()
            read_fd, write_fd = os.pipe()
            config_fd = snapshot_fd(self.broker_config)
            prefix_fd = snapshot_fd(bytes(record['prefix']), maximum=MAX_PREFIX)
            conn.setblocking(True)
            process = subprocess.Popen([sys.executable, '-I', '-B', str(BROKER), '--connection',
                                        '--settings-fd', str(config_fd), '--library', str(self.args.library),
                                        '--status-fd', str(write_fd), '--preamble-fd', str(prefix_fd)],
                                       stdin=conn, stdout=subprocess.DEVNULL,
                                       pass_fds=(write_fd, config_fd, prefix_fd), start_new_session=True)
            os.set_blocking(read_fd, False)
            self.selector.register(read_fd, selectors.EVENT_READ, process.pid)
            registered = True
            self.children[process.pid] = [process, time.monotonic() + self.settings.auth_timeout + 3, read_fd]
            self.gate.promote(ident, process.pid)
            read_fd = None
        except Exception as error:
            if process is not None:
                self.children.pop(process.pid, None)
                self.gate.forget(process.pid)
            if registered:
                self.selector.unregister(read_fd)
            _stop_spawn(process)
            self.gate.forget(ident)
            log('connection_rejected', source=record['peer'], reason='broker_start_failed', detail=str(error)[:256])
        finally:
            self.preflights.pop(ident, None)
            conn.close()
            _close(read_fd)
            _close(write_fd)
            _close(config_fd)
            _close(prefix_fd)

    def _status_event(self, pid, fd):
        record = self.children.get(pid)
        if record is None or record[2] != fd:
            return
        try:
            data = os.read(fd, 1)
        except BlockingIOError:
            return
        except OSError:
            data = b''
        if data == b'A':
            self.gate.authenticated(pid)
        self.selector.unregister(fd)
        _close(fd)
        record[2] = None

    def reap(self):
        now = time.monotonic()
        for ident, record in list(self.preflights.items()):
            if now > record['deadline']:
                if record['ready']:
                    reason, penalize = 'preflight_queue_timeout', False
                elif record['identified']:
                    # A client may await our KEXINIT or be slow after sending
                    # a valid identification. Close on the same absolute
                    # deadline without turning that ambiguity into a ban.
                    reason, penalize = 'preflight_kex_timeout', False
                else:
                    reason, penalize = 'preflight_timeout', True
                self._drop_preflight(ident, reason, penalize=penalize)
        for pid, (process, deadline, fd) in list(self.children.items()):
            if pid in self.gate.pending and time.monotonic() > deadline:
                log('auth_timeout', source=self.gate.pending[pid])
                try:
                    os.killpg(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            if process.poll() is not None:
                if fd is not None:
                    self.selector.unregister(fd)
                    _close(fd)
                self.gate.end(pid)
                self.children.pop(pid)

    def run(self):
        def stop(_signum, _frame):
            self.running = False
        def request_reload(_signum, _frame):
            self.reload_pending = True
        previous = {sig: signal.signal(sig, stop) for sig in (signal.SIGTERM, signal.SIGINT)}
        if self.managed:
            previous[signal.SIGHUP] = signal.signal(signal.SIGHUP, request_reload)
        try:
            # Do not advertise readiness before SIGHUP has a handler: an
            # immediate installer reload must never hit the default terminate.
            if self.managed:
                self._publish()
            while self.running:
                if self.reload_pending:
                    self.reload_pending = False
                    self.reload()
                for key, mask in self.selector.select(.1):
                    if not self.running:
                        break
                    if key.data == LISTENER:
                        if key.fileobj is self.listener:
                            self.accept()
                    elif isinstance(key.data, tuple) and key.data[0] == 'preflight':
                        self._preflight_event(key.data, mask)
                    else:
                        self._status_event(key.data, key.fd)
                self.reap()
                self._promote_ready()
        finally:
            self.close()
            for sig, handler in previous.items():
                signal.signal(sig, handler)

    def close(self):
        self.listener.close()
        for record in self.preflights.values():
            record['socket'].close()
        self.preflights.clear()
        self.selector.close()
        for process, _, fd in self.children.values():
            _close(fd)
            try:
                process.terminate()
            except ProcessLookupError:
                pass
        self.children.clear()
        if self.code_lease is not None:
            self.code_lease.close()
            self.code_lease = None
