"""Bounded private SOCK_SEQPACKET RPC; no public socket or pickle interface."""
import socket
import struct

MAX_MESSAGE = 131072
HEADER = struct.Struct('>II')
BOOTSTRAP = 0
FAILURE = 0xffffffff


def send(sock, kind, value=0, data=b''):
    if not isinstance(data, bytes) or len(data) > MAX_MESSAGE - HEADER.size:
        raise ValueError('Broker message exceeds its limit')
    packet = HEADER.pack(kind, value) + data
    if sock.send(packet) != len(packet):
        raise OSError('Incomplete private broker message')


def receive(sock):
    packet, ancillary, flags, _ = sock.recvmsg(MAX_MESSAGE)
    if not packet:
        raise EOFError('Private broker closed')
    if ancillary or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC) or len(packet) < HEADER.size:
        raise ValueError('Malformed private broker message')
    return (*HEADER.unpack_from(packet), packet[HEADER.size:])


def request(sock, kind, value=0, data=b''):
    send(sock, kind, value, data)
    reply, ident, result = receive(sock)
    if reply == FAILURE:
        raise PermissionError('The privileged broker refused this request')
    if (reply, ident) != (kind, value):
        raise ValueError('Unexpected private broker reply')
    return result
