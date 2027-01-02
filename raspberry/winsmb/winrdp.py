"""Just enough RDP to look like Windows 11 Remote Desktop up to the password check.

X.224 request, then TLS, then CredSSP (NLA only) with NTLM. Every login fails.
Pure logic: the caller moves the bytes. All input comes from an attacker:
anything malformed raises ValueError or struct.error, and the caller drops
the connection.
"""

import ssl
import struct

import strumenti
from winsmb import (
    LOGON_FAILURE,
    NTLM,
    NTLM_OID,
    _der,
    _spnego,
    ntlm_challenge,
    ntlm_identity,
)

MAX_TPKT = 4096
MAX_TSREQUEST = 65536
MAX_ROUNDS = 8  # TSRequests allowed before a login

CONFIRM = bytes.fromhex("0300000b06d00000123400")  # no negotiation request
FAILURE = bytes.fromhex("03000013 0ed00000123400 03000800 05000000".replace(" ", ""))
NEG_HEAD = bytes.fromhex("03000013 0ed00000123400 02 1f 0800".replace(" ", ""))
# TSRequest { version 6, errorCode LOGON_FAILURE }, sent after the login attempt
ERROR_ANSWER = _der(
    0x30,
    b"\xa0\x03\x02\x01\x06"
    + _der(0xA4, _der(0x02, struct.pack(">I", LOGON_FAILURE))),
)


def make_context(pem_path):
    """Server side TLS from one PEM file holding the key and the certificate."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.num_tickets = 0
    context.load_cert_chain(pem_path)
    return context


def _header(data, pos):
    """(size, content start) of the DER element at pos; None if cut short."""
    if pos + 2 > len(data):
        return None
    first = data[pos + 1]
    if first < 0x80:
        return first, pos + 2
    count = first - 0x80
    if count not in (1, 2, 3):
        raise ValueError("DER length form")
    start = pos + 2 + count
    if start > len(data):
        return None
    return int.from_bytes(data[pos + 2 : start], "big"), start


def _frame(data):
    """Length of the TSRequest at the start of data; None while incomplete."""
    if not data:
        return None
    if data[0] != 0x30:
        raise ValueError("TSRequest is not a SEQUENCE")
    head = _header(data, 0)
    if head is None:
        return None
    size, start = head
    total = start + size
    if total > MAX_TSREQUEST:
        raise ValueError("TSRequest too big")
    return total if len(data) >= total else None


def _tlv(data, pos):
    head = _header(data, pos)
    if head is None:
        raise ValueError("DER cut short")
    size, start = head
    end = start + size
    if end > len(data):
        raise ValueError("DER cut short")
    return data[pos], data[start:end], end


def _items(data):
    pos = 0
    while pos < len(data):
        tag, body, pos = _tlv(data, pos)
        yield tag, body


def _negotiation_token(message):
    """First token of [1] negoTokens: SEQUENCE OF SEQUENCE { [0] OCTET STRING }."""
    _, outer, _ = _tlv(message, 0)
    for tag, body in _items(outer):
        if tag != 0xA1:
            continue
        for _, seq_of in _items(body):
            for _, entry in _items(seq_of):
                for _, field in _items(entry):
                    for _, token in _items(field):
                        return token
    raise ValueError("no negoToken")


def _version(message):
    _, outer, _ = _tlv(message, 0)
    if outer[:4] == b"\xa0\x03\x02\x01" and len(outer) > 4:
        return outer[4]
    return 6  # the client did not say: CredSSP treats it as version 6


def _tsrequest(token):
    """TSRequest version 6 carrying one negoToken."""
    token_field = _der(0xA0, _der(0x04, token))
    negotiation = _der(0xA1, _der(0x30, _der(0x30, token_field)))
    return _der(0x30, b"\xa0\x03\x02\x01\x06" + negotiation)


class Session:
    """One RDP connection. on_request(cookie_user) runs once when the X.224
    request arrives; on_login({DOMAIN, USERNAME, WORKSTATION}) on each NTLM
    login. Logins are never accepted."""

    def __init__(self, name, context, on_request, on_login):
        self.name = name
        self.context = context
        self.on_request = on_request
        self.on_login = on_login
        self.closed = False
        self._buf = b""  # bytes before TLS: the X.224 request
        self._tls_in = ssl.MemoryBIO()
        self._tls_out = ssl.MemoryBIO()
        self._tls = None
        self._ready = False  # TLS handshake done
        self._app = b""  # decrypted CredSSP bytes not parsed yet
        self._rounds = 0
        self._logged = False
        self.user = None  # cookie user from the X.224 request
        self.protocols = None  # protocols the client asked for
        self.client = None  # tool named by the cookie or the login

    def feed(self, data):
        if self.closed:
            return b""
        if self._tls is None:
            return self._x224_bytes(data)
        return self._tls_step(data)

    def _x224_bytes(self, data):
        self._buf += data
        if len(self._buf) < 4:
            return b""
        if self._buf[:2] != b"\x03\x00":
            raise ValueError("not TPKT")
        size = struct.unpack_from(">H", self._buf, 2)[0]
        if not 11 <= size <= MAX_TPKT:
            raise ValueError("TPKT length")
        if len(self._buf) < size:
            return b""
        request, rest = self._buf[:size], self._buf[size:]
        self._buf = b""
        answer = self._x224(request)
        if self.closed:
            return answer
        self._tls = self.context.wrap_bio(self._tls_in, self._tls_out, server_side=True)
        return answer + self._tls_step(rest)

    def _x224(self, request):
        if request[4] != len(request) - 5 or request[5] != 0xE0:
            raise ValueError("X.224 header")
        rest, user = request[11:], None
        if rest[:1] not in (b"", b"\x01"):  # routing token line, ends in CRLF
            end = rest.find(b"\r\n")
            if end < 0:
                raise ValueError("routing token")
            line, rest = rest[:end], rest[end + 2 :]
            if line.startswith(b"Cookie:") and b"mstshash=" in line:
                user = line.split(b"mstshash=", 1)[1].decode("latin-1")[:256]
        if rest and (
            len(rest) < 8 or rest[0] != 1 or struct.unpack_from("<H", rest, 2)[0] != 8
        ):
            raise ValueError("negotiation request")
        self.user = user
        self.protocols = struct.unpack_from("<I", rest, 4)[0] if rest else None
        self.client = strumenti.rdp_client(user, self.protocols, None)
        self.on_request(user)
        if not rest:
            self.closed = True
            return CONFIRM
        protocols = self.protocols  # trailing block ignored
        if protocols & 8:
            return NEG_HEAD + struct.pack("<I", 8)  # HYBRID_EX
        if protocols & 2:
            return NEG_HEAD + struct.pack("<I", 2)  # HYBRID
        self.closed = True
        return FAILURE  # HYBRID_REQUIRED_BY_SERVER

    def _tls_step(self, data):
        self._tls_in.write(data)
        try:
            if not self._ready:
                self._tls.do_handshake()
                self._ready = True
            self._read_app()
        except ssl.SSLWantReadError:
            pass
        except ssl.SSLError:  # bad TLS: send the pending alert and close
            self.closed = True
        return self._tls_out.read()

    def _read_app(self):
        # Parse what was already decrypted before acting on EOF or a TLS error,
        # so a login sent just before close_notify is still recorded.
        eof = False
        try:
            while True:
                try:
                    chunk = self._tls.read(65536)
                except ssl.SSLWantReadError:
                    break
                if not chunk:
                    eof = True
                    break
                self._app += chunk
        except ssl.SSLError:
            try:
                self._credssp()
            except ssl.SSLError:  # the TLS side is dead; the login is already logged
                pass
            raise
        self._credssp()
        if eof:
            self.closed = True

    def _credssp(self):
        while not self.closed:
            total = _frame(self._app)
            if total is None:
                return
            message, self._app = self._app[:total], self._app[total:]
            answer = self._request(message)
            if answer:
                self._tls.write(answer)
            self._rounds += 1
            if self._logged:
                self.closed = True
                self._close_tls()
            elif self._rounds >= MAX_ROUNDS:
                self.closed = True

    def _close_tls(self):
        try:
            self._tls.unwrap()  # sends close_notify; the peer's reply is not needed
        except ssl.SSLError:
            pass

    def _request(self, message):
        at = message.find(NTLM)
        if at < 0:
            if NTLM_OID not in message:
                raise ValueError("no NTLM offered")
            return _tsrequest(_spnego(b""))  # ask for NTLM
        ntlm = message[at:]
        step = struct.unpack_from("<I", ntlm, 8)[0]
        if step == 1:
            raw = _negotiation_token(message).startswith(NTLM)
            token = ntlm_challenge(struct.unpack_from("<I", ntlm, 12)[0], self.name)
            return _tsrequest(token if raw else _spnego(token))
        if step != 3:
            raise ValueError("NTLM message type")
        self.client = strumenti.rdp_client(self.user, self.protocols, ntlm) or self.client
        self.on_login(ntlm_identity(ntlm))  # the proof is never read
        self._logged = True
        version = _version(message)
        return ERROR_ANSWER if version in (3, 4) or version >= 6 else b""
