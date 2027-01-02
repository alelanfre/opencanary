"""Just enough SMB2 to look like Windows 11 file sharing up to the login.

Every login fails. Constants match what a real Windows 11 answers.
All input comes from an attacker: anything malformed raises ValueError or
struct.error, and the caller drops the connection.
"""

import os
import struct
import time
import uuid

import strumenti

MAX_MESSAGE = 0x10000

NEGOTIATE, SESSION_SETUP, CANCEL = 0, 1, 12

MORE_PROCESSING = 0xC0000016
INVALID_PARAMETER = 0xC000000D
LOGON_FAILURE = 0xC000006D
ACCESS_DENIED = 0xC0000022
NOT_SUPPORTED = 0xC00000BB
SESSION_DELETED = 0xC0000203

DIALECTS = (0x311, 0x302, 0x300, 0x210, 0x202)
WILDCARD = 0x2FF  # "SMB 2.???": the client must negotiate again

NTLM = b"NTLMSSP\0"
NTLM_OID = bytes.fromhex("060a2b06010401823702020a")
# SPNEGO hint offering NEGOEX and NTLM, as Windows does outside a domain.
MECH_LIST = bytes.fromhex(
    "602806062b0601050502a01e301ca01a3018060a2b06010401823702021e"
    "060a2b06010401823702020a"
)
WINDOWS_VERSION = struct.pack("<BBHI", 10, 0, 26100, 0x0F000000)
ERROR_BODY = struct.pack("<HBBIB", 9, 0, 0, 0, 0)


def _cut(data, offset, length):
    if offset + length > len(data):
        raise ValueError("field outside the message")
    return data[offset : offset + length]


def _filetime():
    return int((time.time() + 11644473600) * 10**7)


def _der(tag, body):
    size = len(body)
    if size < 0x80:
        return bytes([tag, size]) + body
    if size < 0x100:
        return bytes([tag, 0x81, size]) + body
    return struct.pack(">BBH", tag, 0x82, size) + body


def _spnego(token):
    body = b"\xa0\x03\x0a\x01\x01" + _der(0xA1, NTLM_OID)
    if token:
        body += _der(0xA2, _der(0x04, token))
    return _der(0xA1, _der(0x30, body))


def ntlm_challenge(client_flags, name):
    name = name.encode("utf-16-le")
    info = b"".join(struct.pack("<HH", i, len(name)) + name for i in (2, 1, 4, 3))
    info += struct.pack("<HHQHH", 7, 8, _filetime(), 0, 0)
    flags = client_flags & 0xE2188275 | 0x00820000
    return (
        NTLM
        + struct.pack("<IHHI", 2, len(name), len(name), 56)
        + struct.pack("<I8s8x", flags, os.urandom(8))
        + struct.pack("<HHI", len(info), len(info), 56 + len(name))
        + WINDOWS_VERSION
        + name
        + info
    )


def ntlm_identity(token):
    """Who is asking. The password proof is ignored on purpose: it is a
    crackable hash, and Windows can send it without the user knowing."""
    flags = struct.unpack_from("<I", token, 60)[0]
    encoding = "utf-16-le" if flags & 1 else "latin-1"
    found = {}
    for key, at in (("DOMAIN", 28), ("USERNAME", 36), ("WORKSTATION", 44)):
        length, _, offset = struct.unpack_from("<HHI", token, at)
        found[key] = _cut(token, offset, length).decode(encoding, "replace")[:256]
    return found


class Session:
    """One connection. `reply` maps a client message to our answer, or None to
    stay silent. Login attempts go to `on_login`."""

    def __init__(self, name, on_login):
        self.name = name
        self.on_login = on_login
        self.guid = uuid.uuid5(uuid.NAMESPACE_DNS, name).bytes_le
        self.dialect = None
        self.session_id = 0
        self.offered = ()  # dialects the client offered
        self.first = b""  # its first message, cut, for naming the tool
        self.client = None  # tool or Windows version, once known
        self.hint = None  # "SMB1", "dialetti" or "estraneo", if seen

    def _note(self, kind):
        if self.hint is None:
            self.hint = kind

    def tool(self):
        """CLIENT and DIALECT for the log: only what is known."""
        found = {}
        if self.client:
            found["CLIENT"] = self.client
        dialect = strumenti.dialect_name(self.dialect or 0)
        if dialect:
            found["DIALECT"] = dialect
        return found

    def refused(self):
        """The framing itself is wrong: the bytes are not SMB at all."""
        self._note("estraneo")

    def _learn(self, ntlm=None):
        self.client = strumenti.smb_client(ntlm, self.offered, self.first) or self.client

    def reply(self, message):
        if not self.first:
            self.first = bytes(message[:512])
        if message[:4] == b"\xffSMB":
            return self._smb1(message)
        if message[:4] != b"\xfeSMB" or len(message) < 64:
            self._note("estraneo")
            raise ValueError("not SMB2")
        command = struct.unpack_from("<H", message, 12)[0]
        if command == CANCEL:
            return None
        if command == NEGOTIATE:
            return self._negotiate(message)
        if self.dialect in (None, WILDCARD):
            raise ValueError("command before negotiation")
        if command == SESSION_SETUP:
            return self._session_setup(message)
        return self._answer(message, SESSION_DELETED, ERROR_BODY)

    def _answer(self, request, status, body, session_id=None):
        charge, _, command = struct.unpack_from("<HIH", request, 6)
        message_id, reserved, _, old_session = struct.unpack_from("<QIIQ", request, 24)
        if session_id is None:
            session_id = old_session
        return (
            struct.pack("<4sHHIHH", b"\xfeSMB", 64, charge, status, command, 1)
            + struct.pack("<IIQII", 1, 0, message_id, reserved, 0)
            + struct.pack("<Q16x", session_id)
            + body
        )

    def _smb1(self, message):
        # Windows 11 has no SMB1: it only accepts the offer to move to SMB2.
        # Who offers that is an ordinary client; the others want the old version.
        moves_on = b"\x02SMB 2.???\0" in message or b"\x02SMB 2.002\0" in message
        self._note("dialetti" if moves_on else "SMB1")
        self._learn()
        if message[4:5] != b"\x72" or self.dialect is not None:
            raise ValueError("SMB1")
        if b"\x02SMB 2.???\0" in message:
            self.dialect = WILDCARD
        elif b"\x02SMB 2.002\0" in message:
            self.dialect = 0x202
        else:
            raise ValueError("SMB1 only")
        return self._answer(bytes(64), 0, self._negotiate_body(7, b"", 0))

    def _negotiate(self, message):
        if self.dialect not in (None, WILDCARD):
            raise ValueError("negotiated twice")
        size, count, _, _, capabilities = struct.unpack_from("<HHHHI", message, 64)
        if size != 36 or count == 0:
            return self._answer(message, INVALID_PARAMETER, ERROR_BODY)
        offered = struct.unpack(f"<{count}H", _cut(message, 100, count * 2))
        dialect = next((d for d in DIALECTS if d in offered), None)
        if dialect is None:
            return self._answer(message, NOT_SUPPORTED, ERROR_BODY)
        contexts, number = b"", 0
        if dialect == 0x311:
            contexts, number = self._contexts(message)
            if not number:
                return self._answer(message, INVALID_PARAMETER, ERROR_BODY)
        self.dialect = dialect
        self.offered = offered
        self._learn()
        self._note("dialetti")
        body = self._negotiate_body(capabilities, contexts, number)
        return self._answer(message, 0, body)

    def _negotiate_body(self, client_capabilities, contexts, number):
        capabilities, size = 7, 0x800000
        if self.dialect == 0x202:
            capabilities, size = 1, 0x10000
        elif self.dialect == 0x311:
            capabilities |= client_capabilities & 0x28
        elif self.dialect in (0x300, 0x302):
            capabilities |= client_capabilities & 0x68
        padding = -len(MECH_LIST) % 8 if contexts else 0
        at = 128 + len(MECH_LIST) + padding if contexts else 0
        return (
            struct.pack("<HHHH16s", 65, 3, self.dialect, number, self.guid)
            + struct.pack("<IIII", capabilities, size, size, size)
            + struct.pack("<QQHHI", _filetime(), 0, 128, len(MECH_LIST), at)
            + MECH_LIST
            + bytes(padding)
            + contexts
        )

    def _contexts(self, message):
        """Answer the SMB 3.1.1 options we know: hash, cipher, signing."""
        offset, count = struct.unpack_from("<IH", message, 92)
        answers = {}
        for _ in range(min(count, 16)):
            kind, length = struct.unpack_from("<HH", message, offset)
            data = _cut(message, offset + 8, length)
            offset += 8 + length + -length % 8
            if kind == 1:
                answers[1] = struct.pack("<HHH", 1, 32, 1) + os.urandom(32)
            elif kind in (2, 8):
                known = (1, 2, 3, 4) if kind == 2 else (0, 1, 2)
                n = struct.unpack_from("<H", data)[0]
                offered = struct.unpack(f"<{n}H", _cut(data, 2, n * 2))
                chosen = next((c for c in offered if c in known), None)
                if chosen is not None:
                    answers[kind] = struct.pack("<HH", 1, chosen)
        if 1 not in answers:
            return b"", 0
        out = b""
        for kind, data in answers.items():
            out += bytes(-len(out) % 8)
            out += struct.pack("<HHI", kind, len(data), 0) + data
        return out, len(answers)

    def _session_setup(self, message):
        offset, length = struct.unpack_from("<HH", message, 76)
        blob = _cut(message, offset, length)
        at = blob.find(NTLM)
        if at < 0:
            if NTLM_OID not in blob:
                return self._answer(message, INVALID_PARAMETER, ERROR_BODY)
            token = _spnego(b"")  # the client tried NEGOEX first: ask for NTLM
        else:
            ntlm = blob[at:]
            step = struct.unpack_from("<I", ntlm, 8)[0]
            if step == 3:
                who = ntlm_identity(ntlm)
                self._learn(ntlm)
                self.on_login(who)
                status = LOGON_FAILURE if who["USERNAME"] else ACCESS_DENIED
                return self._answer(message, status, ERROR_BODY)
            if step != 1:
                return self._answer(message, INVALID_PARAMETER, ERROR_BODY)
            token = ntlm_challenge(struct.unpack_from("<I", ntlm, 12)[0], self.name)
            if at:
                token = _spnego(token)
        if not self.session_id:
            self.session_id = int.from_bytes(os.urandom(2), "little") << 32 | 9
        body = struct.pack("<HHHH", 9, 0, 72, len(token)) + token
        return self._answer(message, MORE_PROCESSING, body, self.session_id)
