"""Answers for our own computer name on NetBIOS (UDP 137) and LLMNR (UDP 5355).

Only our own name is answered, never WPAD or ISATAP, and only to peers on
a private local network. Replies are always small. All input comes from an
attacker: anything malformed is ignored (ValueError or struct.error inside).
The bytes follow the specifications and were not compared with a real Windows.
"""

import ipaddress
import socket
import struct
from collections import OrderedDict, namedtuple

MAX_QUERY = 512
MAX_REPLY = 300
GROUP = "224.0.0.252"
WORKGROUP = b"WORKGROUP".ljust(15)
NB_TTL = 259200  # seconds, as Windows answers
LLMNR_TTL = 30  # seconds, LLMNR default

NB, NBSTAT = 0x20, 0x21
A, AAAA, ANY = 1, 28, 255
WILDCARD = b"*" + bytes(15)
LOCAL_NETS = [
    ipaddress.ip_network(net)
    for net in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "127.0.0.0/8",
    )
]

Answer = namedtuple("Answer", "reply protocol kind query us")


def local(peer):
    return any(ipaddress.ip_address(peer) in net for net in LOCAL_NETS)


def own_address(peer):
    """The IPv4 address this machine would use towards peer. Sends nothing."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect((peer, 9))  # connect on UDP only picks the route
        return sock.getsockname()[0]
    except OSError:
        return None
    finally:
        sock.close()


def card_address(path="/sys/class/net/wlan0/address"):
    """This machine's Wi-Fi card, 6 bytes. All zeros (if unknown) is what Samba sends."""
    try:
        with open(path) as f:
            card = bytes.fromhex(f.read(32).strip().replace(":", ""))
    except (OSError, ValueError):
        return bytes(6)
    return card if len(card) == 6 else bytes(6)


def _text(raw):
    return "".join(chr(c) if 32 <= c < 127 else "?" for c in raw).rstrip()


def _netbios_name(enc):
    if len(enc) != 32:
        raise ValueError("name length")
    raw = bytearray()
    for i in range(0, 32, 2):
        hi, lo = enc[i] - 0x41, enc[i + 1] - 0x41
        if not (0 <= hi <= 15 and 0 <= lo <= 15):
            raise ValueError("name characters")
        raw.append(hi << 4 | lo)
    return bytes(raw)


def nbns_answer(data, peer, computer, ip_for, card=bytes(6)):
    """Reply to a NetBIOS query about our name, or None if it is not for us."""
    try:
        if not 50 <= len(data) <= MAX_QUERY or not local(peer):
            return None
        txid, flags, questions = struct.unpack_from(">HHH", data, 0)
        if flags & 0xF800 or questions != 1:  # must be a query
            return None
        if data[12] != 0x20 or data[45] != 0:
            return None
        raw = _netbios_name(data[13:45])
        qtype, qclass = struct.unpack_from(">HH", data, 46)
        if qclass != 1:
            return None
        own = computer.encode("ascii", "replace")[:15].ljust(15)
        name, suffix = raw[:15].upper(), raw[15]
        mine = name == own and suffix in (0x00, 0x20)
        if qtype == NBSTAT and (raw == WILDCARD or mine):
            query = "*" if raw == WILDCARD else _text(name)
            names = [
                (own + b"\x00", 0x0400),
                (own + b"\x20", 0x0400),
                (WORKGROUP + b"\x00", 0x8400),
            ]
            rdata = (
                bytes([len(names)])
                + b"".join(n + struct.pack(">H", f) for n, f in names)
                + card + bytes(40)  # network card, then statistics left at zero
            )
            body = struct.pack(">HHIH", NBSTAT, 1, 0, len(rdata)) + rdata
            head = struct.pack(">HHHHHH", txid, 0x8400, 0, 1, 0, 0)
            kind = "stato"
        elif qtype == NB and mine:
            query = _text(name)
            us = ip_for(peer)
            if us is None:
                return None
            body = struct.pack(">HHIHH", NB, 1, NB_TTL, 6, 0) + socket.inet_aton(us)
            head = struct.pack(">HHHHHH", txid, 0x8500, 0, 1, 0, 0)
            kind = "nome"
        else:
            return None
        if qtype == NBSTAT:
            us = ip_for(peer)
            if us is None:
                return None
        reply = head + data[12:46] + body
        if len(reply) > MAX_REPLY:
            return None
        return Answer(reply, "NetBIOS", kind, query, us)
    except (ValueError, struct.error, UnicodeError):
        return None


def _labels(data):
    labels, pos = [], 12
    while True:
        if pos >= len(data) or len(labels) > 8:
            raise ValueError("labels")
        size = data[pos]
        if size == 0:
            return labels, pos + 1
        if size > 63:  # also refuses compression pointers
            raise ValueError("label size")
        labels.append(data[pos + 1 : pos + 1 + size])
        if len(labels[-1]) != size:
            raise ValueError("label cut")
        pos += 1 + size


def llmnr_answer(data, peer, computer, ip_for):
    """Reply to an LLMNR question about our name, or None if it is not for us."""
    try:
        if not 18 <= len(data) <= MAX_QUERY or not local(peer):
            return None
        txid, flags, questions = struct.unpack_from(">HHH", data, 0)
        if flags & 0xF800 or questions != 1:
            return None
        labels, end = _labels(data)
        qtype, qclass = struct.unpack_from(">HH", data, end)
        if qclass & 0x7FFF != 1 or len(labels) != 1:
            return None
        if labels[0].lower() != computer.encode("ascii", "replace")[:15].lower():
            return None
        if qtype not in (A, AAAA, ANY):
            return None
        us = ip_for(peer)
        if us is None:
            return None
        question = data[12 : end + 4]
        if qtype == AAAA:  # no IPv6 here: answer "no records", as Windows does
            reply = struct.pack(">HHHHHH", txid, 0x8000, 1, 0, 0, 0) + question
        else:
            answer = data[12:end] + struct.pack(">HHIH", A, 1, LLMNR_TTL, 4)
            reply = (
                struct.pack(">HHHHHH", txid, 0x8000, 1, 1, 0, 0)
                + question
                + answer
                + socket.inet_aton(us)
            )
        return Answer(reply, "LLMNR", "indirizzo", _text(labels[0]), us)
    except (ValueError, struct.error, UnicodeError):
        return None


class Throttle:
    """Log each (peer, protocol, kind) at most once per window, with a memory cap."""

    def __init__(self, now, window=600, size=256):
        self.now, self.window, self.size = now, window, size
        self.seen = OrderedDict()

    def allow(self, key):
        moment = self.now()
        last = self.seen.get(key)
        if last is not None and moment - last < self.window:
            return False
        self.seen[key] = moment
        self.seen.move_to_end(key)
        while len(self.seen) > self.size:
            self.seen.popitem(last=False)
        return True
