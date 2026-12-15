"""Bounded SSH identification/KEX preflight, before privileged worker creation.

The native parser remains authoritative. This small gate checks only the first
wire frame's bounds/type and preserves every received byte for that parser.
"""
IDENTIFICATION = b'SSH-2.0-HotStone\r\n'
MAX_IDENTIFICATION = 255
MAX_PACKET = 35000
MAX_PREFIX = MAX_IDENTIFICATION + MAX_PACKET
INITIAL_TIMEOUT = 5.0
QUEUE_TIMEOUT = 10.0
MAX_HANDSHAKES_PER_SOURCE = 1


def ready(prefix):
    """Return true at a complete initial KEXINIT; reject malformed framing.

    No algorithm list, key or signature is parsed by the root listener. Clients
    must send their SSH-2 identification and initial KEXINIT within five seconds.
    A deadline after a valid complete identification closes the socket without
    a source penalty; malformed framing is still rejected immediately.
    """
    if len(prefix) > MAX_PREFIX:
        raise ValueError('Preauthentication prefix exceeds its limit')
    newline = prefix.find(b'\n')
    if newline < 0:
        if len(prefix) >= MAX_IDENTIFICATION:
            raise ValueError('SSH identification exceeds 255 bytes')
        return False
    if newline >= MAX_IDENTIFICATION or b'\x00' in prefix[:newline]:
        raise ValueError('Invalid SSH identification')
    identification = prefix[:newline].removesuffix(b'\r')
    if not identification.startswith(b'SSH-2.0-') or len(identification) <= 8:
        raise ValueError('SSH-2 client identification is required')
    offset = newline + 1
    # IGNORE/DEBUG are permitted before KEX by the existing native parser.
    # Count and total-prefix bounds keep this gate's work/memory finite; their
    # payloads and strict-KEX semantics are still checked by the native engine.
    for _ in range(65):
        if len(prefix) < offset + 4:
            return False
        length = int.from_bytes(prefix[offset:offset + 4], 'big')
        if not 12 <= length <= MAX_PACKET - 4 or (length + 4) % 8:
            raise ValueError('Invalid initial SSH packet length')
        if offset + 4 + length > MAX_PREFIX:
            raise ValueError('Initial SSH exchange exceeds its prefix bound')
        if len(prefix) < offset + 6:
            return False
        padding, message = prefix[offset + 4:offset + 6]
        if padding < 4 or padding + 1 >= length or message not in (2, 4, 20):
            raise ValueError('Invalid packet before initial KEXINIT')
        if len(prefix) < offset + 4 + length:
            return False
        if message == 20:
            return True
        offset += 4 + length
    raise ValueError('Too many packets before initial KEXINIT')


class Replay:
    """Replay gate-consumed bytes and exactly one already-sent identification.

    The native engine computes its exchange hash over its own identification;
    equality is mandatory before suppressing that one write. A future native
    identification change therefore fails closed instead of changing transcripts.
    """
    def __init__(self, prefix=b''):
        if not isinstance(prefix, bytes) or len(prefix) > MAX_PREFIX:
            raise ValueError('Invalid preauthentication prefix')
        if prefix and not ready(prefix):
            raise ValueError('Incomplete preauthentication prefix')
        self.prefix = prefix
        self.position = 0
        self.skip_identification = bool(prefix)
        self.identifier = bytearray()

    def read(self, size, read):
        if self.position < len(self.prefix):
            end = min(len(self.prefix), self.position + size)
            data = self.prefix[self.position:end]
            self.position = end
            return data
        return read(size)

    def write(self, block, write):
        if not self.skip_identification:
            write(block)
            return
        needed = len(IDENTIFICATION) - len(self.identifier)
        self.identifier.extend(block[:needed])
        if not IDENTIFICATION.startswith(self.identifier):
            raise ValueError('Native SSH identification differs from preflight')
        if len(self.identifier) == len(IDENTIFICATION):
            self.skip_identification = False
            if len(block) > needed:
                write(block[needed:])
