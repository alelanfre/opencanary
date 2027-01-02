"""NetBIOS session service (port 139): just enough to reach the fake SMB login.

A frame is: type (1 byte), flags (1 byte, bit 0 is bit 16 of the length),
length (2 bytes, big endian). Everything comes from an attacker: bad input
raises ValueError (reset) or gets the 0x8f refusal, as Windows does.
"""

import struct

import winsmb

KEEPALIVE, SESSION_MESSAGE, SESSION_REQUEST = 0x85, 0x00, 0x81
MAX_MESSAGES = 200  # frames per connection, keepalives included
MAX_REQUEST = 255  # two encoded names fit in far less

POSITIVE, NEGATIVE = 0x82, 0x83
NOT_LISTENING, NOT_PRESENT, UNSPECIFIED = 0x80, 0x82, 0x8F
SUFFIX_SERVER, SUFFIX_WORKSTATION = 0x20, 0x00


def frame(kind, body=b""):
    if len(body) > winsmb.MAX_MESSAGE:
        raise ValueError("frame too long")
    size = len(body)
    return bytes([kind, (size >> 16) & 1]) + struct.pack(">H", size & 0xFFFF) + body


def _name(body, pos):
    """One first-level encoded name and its scope. Returns (16 bytes, next pos)."""
    if pos + 34 > len(body) or body[pos] != 0x20:
        raise ValueError("bad name")
    raw = bytearray(16)
    for i in range(16):
        high = body[pos + 1 + 2 * i] - 0x41
        low = body[pos + 2 + 2 * i] - 0x41
        if not (0 <= high <= 15 and 0 <= low <= 15):
            raise ValueError("bad name")
        raw[i] = high << 4 | low
    pos += 33
    for _ in range(8):
        if pos >= len(body):
            raise ValueError("bad scope")
        size = body[pos]
        pos += 1
        if size == 0:
            break
        if size > 63 or pos + size > len(body):
            raise ValueError("bad scope")
        pos += size
    else:
        raise ValueError("bad scope")
    return bytes(raw), pos


def _text(raw):
    """Name as printable text for the log, 256 characters at most."""
    text = "".join(chr(c) if 0x20 <= c < 0x7F else "?" for c in raw[:15])
    return text.rstrip(" ")[:256]


class Session:
    """One connection. `feed` takes what the client sent and returns our answer.
    Once `closed` is True the caller sends the answer and hangs up.
    `called` and `calling` hold the names from the session request."""

    def __init__(self, name, on_login):
        self.name = name.upper()
        self.on_login = on_login
        self.buffer = bytearray()
        self.smb = None
        self.called = ""
        self.calling = ""
        self.messages = 0
        self.closed = False

    def feed(self, data):
        self.buffer += data
        buf, out, pos = self.buffer, bytearray(), 0
        while not self.closed and len(buf) - pos >= 4:
            kind = buf[pos]
            size = ((buf[pos + 1] & 1) << 16) | struct.unpack_from(">H", buf, pos + 2)[0]
            if kind == KEEPALIVE:
                if size > winsmb.MAX_MESSAGE:
                    raise ValueError("keepalive too long")
            elif self.smb is None:
                if kind != SESSION_REQUEST or size > MAX_REQUEST:
                    out += self._negative(UNSPECIFIED)  # before any session
                    break
            elif kind != SESSION_MESSAGE:
                raise ValueError("unknown type in session")
            elif size > winsmb.MAX_MESSAGE:
                raise ValueError("message too long")
            if len(buf) - pos < 4 + size:
                break
            body = bytes(buf[pos + 4 : pos + 4 + size])
            pos += 4 + size
            self.messages += 1
            if self.messages > MAX_MESSAGES:
                raise ValueError("too many messages")
            if kind == SESSION_REQUEST:
                out += self._request(body)
            elif kind == SESSION_MESSAGE:
                answer = self.smb.reply(body)
                if answer:
                    out += frame(SESSION_MESSAGE, answer)
        del buf[:pos]
        return bytes(out)

    def _request(self, body):
        try:
            called, pos = _name(body, 0)
            calling, _ = _name(body, pos)
        except ValueError:
            return self._negative(UNSPECIFIED)
        self.called, self.calling = _text(called), _text(calling)
        if self.called.upper() != self.name:
            return self._negative(NOT_PRESENT)
        if called[15] == SUFFIX_SERVER:
            self.smb = winsmb.Session(self.name, self.on_login)
            return frame(POSITIVE)
        if called[15] == SUFFIX_WORKSTATION:
            return self._negative(NOT_LISTENING)
        return self._negative(NOT_PRESENT)

    def _negative(self, code):
        self.closed = True
        return frame(NEGATIVE, bytes([code]))
