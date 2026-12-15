"""Bound cheap preauthentication separately from expensive SSH workers."""
from collections import OrderedDict
import ipaddress
import time

from preauth import MAX_HANDSHAKES_PER_SOURCE


def _validate_ipv6_prefix(value):
    if type(value) is not int or not 1 <= value <= 128:
        raise ValueError('source_ipv6_prefix_length must be an integer from 1 to 128')
    return value


def source_key(address, ipv6_prefix_length=48):
    ipv6_prefix_length = _validate_ipv6_prefix(ipv6_prefix_length)
    ip = ipaddress.ip_address(address.split('%')[0])
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    # /48 remains the compatible default; operators may separate neighboring
    # networks explicitly. Mapped IPv4 peers always share the real IPv4 /32.
    return str(ipaddress.ip_network((ip, ipv6_prefix_length if ip.version == 6 else 32), strict=False))


def administrator_peer(address, networks):
    """Classify the actual TCP peer, never its aggregate source or SSH env."""
    ip = ipaddress.ip_address(address.split('%')[0])
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return any(ip.version == network.version and ip in network for network in networks)


def source_bucket(address, trusted, ipv6_prefix_length=48):
    # The class is computed from the actual TCP peer by the listener. An
    # untrusted neighbor in the same IPv6 /48 must not spend admin reservations
    # or poison their penalties. Limits still apply inside each source class.
    return ('admin:' if trusted else 'public:') + source_key(address, ipv6_prefix_length)


def _ipv6_bucket(source):
    for label in ('admin:', 'public:'):
        if source.startswith(label):
            source = source[len(label):]
            break
    try:
        return ipaddress.ip_network(source).version == 6
    except ValueError:
        # Admission also accepts opaque source names in isolated unit callers.
        return False


class Admission:
    def __init__(self, maximum=64, per_source=4, maximum_connections=16, *,
                 maximum_handshakes=8, reserved=0, source_ipv6_prefix_length=48,
                 clock=time.monotonic, random=None):
        self.maximum, self.per_source, self.maximum_connections = maximum, per_source, maximum_connections
        self.maximum_handshakes = min(maximum_handshakes, maximum_connections)
        self.reserved = reserved
        self.clock = clock
        self.pending = {}
        self.connections = {}
        self.failures = OrderedDict()
        self.trusted = set()
        self.peers = {}
        self.source_ipv6_prefix_length = _validate_ipv6_prefix(source_ipv6_prefix_length)
        self.configure(maximum, per_source, maximum_connections, self.maximum_handshakes, reserved)

    def configure(self, maximum, per_source, maximum_connections, maximum_handshakes=8, reserved=0):
        """Reload limits without forgetting any live or pending connection."""
        if not (1 <= per_source <= maximum and 1 <= maximum_handshakes <= maximum_connections):
            raise ValueError('Inconsistent admission limits')
        if reserved not in (0, 2) or reserved and min(maximum, maximum_connections, maximum_handshakes) < 3:
            raise ValueError('Invalid administrator reservation')
        self.maximum, self.per_source, self.maximum_connections = maximum, per_source, maximum_connections
        self.maximum_handshakes = maximum_handshakes
        self.reserved = reserved

    def forget(self, ident):
        """Discard an aborted local spawn without penalizing the peer."""
        self.pending.pop(ident, None)
        self.connections.pop(ident, None)
        self.trusted.discard(ident)
        self.peers.pop(ident, None)

    def reclassify(self, networks, source_ipv6_prefix_length=None):
        """Rebucket every real peer while retaining all existing connections.

        A deliberate prefix change discards IPv6 penalties: a penalty accrued
        for an aggregate cannot be assigned correctly to its new subnets.
        IPv4 penalties and histories at an unchanged prefix remain intact.
        Return the number of discarded penalty groups for the reload log.
        """
        prefix = (self.source_ipv6_prefix_length if source_ipv6_prefix_length is None
                  else _validate_ipv6_prefix(source_ipv6_prefix_length))
        networks = tuple(networks)
        trusted_ids = set()
        pending, connections = dict(self.pending), dict(self.connections)
        for ident, peer in self.peers.items():
            trusted = administrator_peer(peer, networks)
            if trusted:
                trusted_ids.add(ident)
            source = source_bucket(peer, trusted, prefix)
            if ident in pending:
                pending[ident] = source
            if ident in connections:
                connections[ident] = source
        failures = self.failures
        if prefix != self.source_ipv6_prefix_length:
            failures = OrderedDict((source, value) for source, value in failures.items()
                                   if not _ipv6_bucket(source))
        discarded = len(self.failures) - len(failures)
        self.trusted, self.pending, self.connections = trusted_ids, pending, connections
        self.failures = failures
        self.source_ipv6_prefix_length = prefix
        return discarded

    def allow(self, source, trusted=False):
        now = self.clock()
        penalty = self.failures.get(source)
        if penalty and penalty[2] > now:
            return False, 'source_penalty'
        if len(self.connections) >= self.maximum_connections:
            return False, 'connection_limit'
        if (not trusted and self.reserved
                and len(self.connections.keys() - self.trusted) >= self.maximum_connections - self.reserved):
            return False, 'reserved_connection_capacity'
        if sum(value == source for value in self.pending.values()) >= self.per_source:
            return False, 'source_preauth_limit'
        if len(self.pending) >= self.maximum:
            return False, 'preauth_limit'
        if (not trusted and self.reserved
                and len(self.pending.keys() - self.trusted) >= self.maximum - self.reserved):
            return False, 'reserved_preauth_capacity'
        return True, ''

    def stage(self, ident, source, trusted=False, peer=None):
        self.pending[ident] = source
        if trusted:
            self.trusted.add(ident)
        if peer is not None:
            self.peers[ident] = peer

    def can_promote(self, source, trusted=False):
        if len(self.connections) >= self.maximum_connections:
            return False
        if (not trusted and self.reserved
                and len(self.connections.keys() - self.trusted) >= self.maximum_connections - self.reserved):
            return False
        active_ids = self.pending.keys() & self.connections.keys()
        active = [self.pending[ident] for ident in active_ids]
        if not trusted and len(active_ids - self.trusted) >= self.maximum_handshakes - self.reserved:
            return False
        return (len(active) < self.maximum_handshakes
                and active.count(source) < MAX_HANDSHAKES_PER_SOURCE
                and self.failures.get(source, (0, 0, 0))[2] <= self.clock())

    def promote(self, staged, ident):
        source = self.pending.pop(staged)
        trusted = staged in self.trusted
        peer = self.peers.get(staged)
        self.trusted.discard(staged)
        self.peers.pop(staged, None)
        self.start(ident, source, trusted=trusted, peer=peer)

    def start(self, ident, source, trusted=False, peer=None):
        self.stage(ident, source, trusted=trusted, peer=peer)
        self.connections[ident] = source

    def authenticated(self, ident):
        source = self.pending.pop(ident, None)
        if source is not None:
            self.failures.pop(source, None)

    def end(self, ident, *, penalize=True):
        source = self.pending.pop(ident, None)
        self.connections.pop(ident, None)
        self.trusted.discard(ident)
        self.peers.pop(ident, None)
        if source is None or not penalize:
            return
        now = self.clock()
        # Sustained failures accumulate across short reconnection pauses. After
        # ten quiet minutes history expires; a successful login clears it too.
        last, count, _ = self.failures.pop(source, (now, 0, 0))
        if now - last > 600:
            count = 0
        count += 1
        delay = min(300, 15 * (2 ** min(count - 4, 5))) if count >= 4 else 0
        self.failures[source] = (now, count, now + delay if delay else 0)
        while len(self.failures) > 4096:
            self.failures.popitem(last=False)
