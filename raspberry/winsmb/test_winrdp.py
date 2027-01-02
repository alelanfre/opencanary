"""Independent checks for winrdp.py, the fake Remote Desktop (NLA only).

Written from the design alone. The client below builds its own X.224, TLS and
CredSSP bytes and shares no code with the server. No twisted needed.

  python test_winrdp.py                          run the tests
  python test_winrdp.py client HOST PORTA UTENTE  one login against a live server
"""

import contextlib
import hashlib
import hmac
import io
import logging
import os
import random
import shutil
import socket
import ssl
import struct
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

import winrdp
import winrdp_cert

NTLM = b"NTLMSSP\x00"
NTLM_OID = bytes.fromhex("060a2b06010401823702020a")
SPNEGO_OID = bytes.fromhex("06062b0601050502")
PASSWORD = "invented-for-the-test"
LOGON_FAILURE = 0xC000006D
ALLOWED = (ValueError, struct.error)

CONFIRM_EX = bytes.fromhex("03 00 00 13 0e d0 00 00 12 34 00 02 1f 08 00 08 00 00 00")
CONFIRM_HYBRID = bytes.fromhex("03 00 00 13 0e d0 00 00 12 34 00 02 1f 08 00 02 00 00 00")
FAILURE = bytes.fromhex("03 00 00 13 0e d0 00 00 12 34 00 03 00 08 00 05 00 00 00")
BARE = bytes.fromhex("03 00 00 0b 06 d0 00 00 12 34 00")
ERROR_REPLY = bytes.fromhex("30 0d a0 03 02 01 06 a4 06 02 04 c0 00 00 6d")

CLIENT_TLS = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
CLIENT_TLS.check_hostname = False
CLIENT_TLS.verify_mode = ssl.CERT_NONE

CONTEXT = None  # server TLS context, made in setUpModule


# ---- byte builders, written from the protocol ----

def der(tag, body):
    size = len(body)
    if size < 0x80:
        head = bytes([size])
    elif size < 0x100:
        head = bytes([0x81, size])
    elif size < 0x10000:
        head = struct.pack(">BH", 0x82, size)
    else:
        head = bytes([0x83]) + size.to_bytes(3, "big")
    return bytes([tag]) + head + body


def tlv(buf, pos=0):
    """Read one DER element: (tag, content, position after it)."""
    tag, first = buf[pos], buf[pos + 1]
    if first < 0x80:
        start, size = pos + 2, first
    else:
        start = pos + 2 + (first & 0x7F)
        size = int.from_bytes(buf[pos + 2 : start], "big")
    return tag, buf[start : start + size], start + size


def tpkt(payload, length=None):
    total = 4 + len(payload) if length is None else length
    return b"\x03\x00" + struct.pack(">H", total) + payload


def x224(cookie=None, requested=None):
    body = b""
    if cookie is not None:
        body += b"Cookie: mstshash=" + cookie + b"\r\n"
    if requested is not None:
        body += b"\x01\x00\x08\x00" + struct.pack("<I", requested)
    head = bytes([6 + len(body), 0xE0]) + bytes(5)  # LI, CR, dst, src, class
    return tpkt(head + body)


def ntlm_type1():
    return NTLM + struct.pack("<II", 1, 0xE2088297) + bytes(16)


def ntlm_type3(user, proof, domain="CASA", workstation="PC-1"):
    fields, payload = b"", b""
    items = (b"", proof, domain, user, workstation, b"")  # LM, NT, 3 names, session key
    for item in items:
        raw = item.encode("utf-16-le") if isinstance(item, str) else item
        fields += struct.pack("<HHI", len(raw), len(raw), 64 + len(payload))
        payload += raw
    return NTLM + struct.pack("<I", 3) + fields + struct.pack("<I", 0xE2088297) + payload


def spnego_init(token=b""):
    body = der(0xA0, der(0x30, NTLM_OID))
    if token:
        body += der(0xA2, der(0x04, token))
    return der(0x60, SPNEGO_OID + der(0xA0, der(0x30, body)))


def spnego_resp(token):
    return der(0xA1, der(0x30, der(0xA2, der(0x04, token))))


def ts_request(version, token=None, pub=None):
    body = der(0xA0, der(0x02, bytes([version])))
    if token is not None:
        body += der(0xA1, der(0x30, der(0x30, der(0xA0, der(0x04, token)))))
    if pub is not None:
        body += der(0xA3, der(0x04, pub))
    return der(0x30, body)


def parse_ts(data):
    """Version, first negoToken and errorCode of a TSRequest (None when absent)."""
    _, body, _ = tlv(data)
    found = {"version": None, "token": None, "error": None}
    pos = 0
    while pos < len(body):
        tag, value, pos = tlv(body, pos)
        if tag == 0xA0:
            found["version"] = tlv(value)[1][0]
        elif tag == 0xA1:
            seq_of = tlv(value)[1]
            seq = tlv(seq_of)[1]
            ctx0 = tlv(seq)[1]
            found["token"] = tlv(ctx0)[1]
        elif tag == 0xA4:
            found["error"] = int.from_bytes(tlv(value)[1], "big")
    return found


def parse_challenge(token):
    """Computer name (target name) and the 8-byte server challenge."""
    at = token.find(NTLM)
    if at < 0:
        raise AssertionError("no NTLM challenge in the token")
    msg = token[at:]
    if struct.unpack_from("<I", msg, 8)[0] != 2:
        raise AssertionError("not an NTLM type 2 message")
    length, _, offset = struct.unpack_from("<HHI", msg, 12)
    return msg[offset : offset + length].decode("utf-16-le"), msg[24:32]


# ---- the client ----

class Client:
    """Client side of one connection. `send(bytes) -> bytes` is the transport:
    it delivers the bytes and returns whatever the server answered."""

    def __init__(self, send):
        self.send = send
        self.inc, self.out = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.tls = CLIENT_TLS.wrap_bio(
            self.inc, self.out, server_side=False, server_hostname="localhost"
        )

    def open(self, request, confirm, glue=False):
        """Send the X.224 request, check the answer, run the TLS handshake.
        With glue, the TLS ClientHello travels in the same send."""
        try:
            self.tls.do_handshake()
        except ssl.SSLWantReadError:
            pass
        hello = self.out.read()
        raw = self.send(request + hello if glue else request)
        if raw[: len(confirm)] != confirm:
            raise AssertionError(f"X.224 answer was {raw[:19].hex()}")
        self.inc.write(raw[len(confirm) :])
        self._handshake(b"" if glue else hello)

    def _handshake(self, flight):
        while True:
            if flight:
                self.inc.write(self.send(flight))
            try:
                self.tls.do_handshake()
                done = True
            except ssl.SSLWantReadError:
                done = False
            flight = self.out.read()
            if not done and not flight:
                raise AssertionError("TLS handshake stalled")
            if done and not flight:
                return

    def write(self, data):
        self.tls.write(data)
        flight = self.out.read()
        if flight:
            self.inc.write(self.send(flight))

    def read(self):
        """Plaintext the server sent so far, and whether it closed TLS."""
        data = b""
        while True:
            try:
                chunk = self.tls.read(65536)
            except ssl.SSLWantReadError:
                return data, False
            except ssl.SSLZeroReturnError:
                return data, True
            if not chunk:  # empty read after the peer's close_notify
                return data, True
            data += chunk


def login(send, user, password=PASSWORD, *, requested=0x0B, cookie=None,
          glue=False, spnego=True, version=6, pub_size=32):
    """A full NLA login attempt. Returns the computer name from the challenge,
    the error code of the last answer (None if none came), and what came back."""
    client = Client(send)
    confirm = CONFIRM_EX if requested & 0x08 else CONFIRM_HYBRID
    client.open(x224(cookie, requested), confirm, glue)

    def wrap(token, init):
        if not spnego:
            return token
        return spnego_init(token) if init else spnego_resp(token)

    client.write(ts_request(version, wrap(ntlm_type1(), True)))
    plain, _ = client.read()
    challenge_token = parse_ts(plain)["token"]
    computer, challenge = parse_challenge(challenge_token)
    proof = hmac.new(password.encode("utf-16-le"), challenge, hashlib.md5).digest()
    client.write(
        ts_request(version, wrap(ntlm_type3(user, proof + bytes(8)), False),
                   pub=b"\x01" * pub_size)
    )
    plain, closed = client.read()
    error = parse_ts(plain)["error"] if plain else None
    return {"computer": computer, "challenge_token": challenge_token,
            "challenge": challenge, "proof": proof,
            "error": error, "raw": plain, "closed": closed}


def mutate(rnd, data):
    data = bytearray(data)
    for _ in range(rnd.randint(1, 4)):
        data[rnd.randrange(len(data))] = rnd.getrandbits(8)
    if rnd.random() < 0.3:
        del data[rnd.randrange(len(data)) :]
    if rnd.random() < 0.2:
        data += bytes(rnd.getrandbits(8) for _ in range(rnd.randint(1, 8)))
    return bytes(data)


def setUpModule():
    global CONTEXT
    directory = tempfile.mkdtemp(prefix="winrdp-test-")
    path = os.path.join(directory, "rdp.pem")
    winrdp_cert.ensure_certificate(path, "DESKTOP-TEST")
    CONTEXT = winrdp.make_context(path)
    _cleanup.append(directory)


_cleanup = []


def tearDownModule():
    for directory in _cleanup:
        shutil.rmtree(directory, ignore_errors=True)


class WinRDPTest(unittest.TestCase):
    def setUp(self):
        self.requests, self.logins = [], []
        self.session = self.new_session()

    def new_session(self, name="DESKTOP-TEST"):
        return winrdp.Session(name, CONTEXT, self.requests.append, self.logins.append)

    def connect(self, session, requested=0x0B):
        client = Client(session.feed)
        client.open(x224(None, requested), CONFIRM_EX if requested & 0x08 else CONFIRM_HYBRID)
        return client

    def test_context_is_tls12_server_without_tickets(self):
        self.assertEqual(CONTEXT.protocol, ssl.PROTOCOL_TLS_SERVER)
        self.assertEqual(CONTEXT.minimum_version, ssl.TLSVersion.TLSv1_2)
        self.assertEqual(CONTEXT.num_tickets, 0)

    def test_full_login_is_recorded_and_refused(self):
        result = login(self.session.feed, "prova")
        self.assertEqual(result["error"], LOGON_FAILURE)
        self.assertEqual(result["raw"], ERROR_REPLY)
        self.assertTrue(result["closed"])
        self.assertTrue(self.session.closed)
        self.assertEqual(
            self.logins, [{"DOMAIN": "CASA", "USERNAME": "prova", "WORKSTATION": "PC-1"}]
        )
        self.assertEqual(self.requests, [None])

    def test_challenge_names_the_computer_spnego_and_raw(self):
        for spnego in (True, False):
            session = self.new_session("ANOTHER-PC")
            result = login(session.feed, "prova", spnego=spnego)
            self.assertEqual(result["computer"], "ANOTHER-PC")
            self.assertEqual(result["error"], LOGON_FAILURE)
            token = result["challenge_token"]
            if spnego:
                self.assertNotEqual(token[:8], NTLM)
                self.assertIn(NTLM, token)
            else:
                self.assertEqual(token[:8], NTLM)
        self.assertEqual(len(self.logins), 2)

    def test_hybrid_only_hybrid_ex_and_mixed(self):
        for requested in (0x02, 0x08, 0x0A, 0x0B):
            session = self.new_session()
            result = login(session.feed, "prova", requested=requested)
            self.assertEqual(result["error"], LOGON_FAILURE, hex(requested))

    def test_ssl_only_and_other_protocols_are_refused(self):
        for requested in (0x00, 0x01, 0x04):
            session = self.new_session()
            self.assertEqual(session.feed(x224(None, requested)), FAILURE, hex(requested))
            self.assertTrue(session.closed)

    def test_no_negotiation_gets_bare_confirm(self):
        self.assertEqual(self.session.feed(x224()), BARE)
        self.assertTrue(self.session.closed)
        self.assertEqual(self.requests, [None])

    def test_cookie_user_is_read(self):
        self.session.feed(x224(b"alice", 0x02))
        self.assertEqual(self.requests, ["alice"])

    def test_cookie_naming_a_tool_sets_the_client(self):
        self.session.feed(x224(b"hydra", 0x0B))
        self.assertEqual(self.session.client, "Hydra")
        self.assertEqual(self.session.protocols, 0x0B)

    def test_plain_cookie_sets_no_client(self):
        self.session.feed(x224(b"alice", 0x0B))
        self.assertIsNone(self.session.client)

    def test_cookie_is_latin1_and_long_names_fit_the_frame(self):
        self.session.feed(x224(b"\xe0lice", 0x08))
        self.assertEqual(self.requests, ["\u00e0lice"])
        session = self.new_session()
        session.feed(x224(b"a" * 230))  # 255 bytes is the largest X.224 LI
        self.assertEqual(self.requests[-1], "a" * 230)

    def test_cookie_user_never_exceeds_256_chars(self):
        # Built by hand. The 256 cap is a defensive limit: a valid one-byte X.224
        # length cannot reach it, so this only checks that nothing above it is
        # ever handed out.
        body = b"Cookie: mstshash=" + b"b" * 300 + b"\r\n"
        head = bytes([(6 + len(body)) & 0xFF, 0xE0]) + bytes(5)
        try:
            self.session.feed(tpkt(head + body))
        except ALLOWED:
            pass
        for user in self.requests:
            self.assertLessEqual(len(user), 256)

    def test_bytes_fed_one_at_a_time(self):
        session = self.new_session()

        def one_by_one(data):
            return b"".join(session.feed(bytes([b])) for b in data)

        result = login(one_by_one, "prova")
        self.assertEqual(result["error"], LOGON_FAILURE)
        self.assertEqual(len(self.logins), 1)
        self.assertEqual(self.requests, [None])
        self.assertTrue(session.closed)

    def test_x224_request_and_tls_hello_glued(self):
        result = login(self.session.feed, "prova", glue=True)
        self.assertEqual(result["error"], LOGON_FAILURE)
        self.assertEqual(len(self.logins), 1)

    def test_bad_tpkt_is_refused(self):
        for data in (tpkt(bytes(30), length=4097), tpkt(bytes(6), length=10),
                     b"\x02\x00\x00\x0b" + bytes(7)):
            with self.subTest(data=data[:4].hex()):
                with self.assertRaises(ALLOWED):
                    self.new_session().feed(data)

    def test_bad_tsrequest_length_is_refused(self):
        for header in (b"\x30\x80", b"\x30\x84\x00\x00\x00\x10", b"\x30\x83\x01\x00\x01"):
            with self.subTest(header=header.hex()):
                session = self.new_session()
                client = self.connect(session)
                with self.assertRaises(ValueError):
                    client.write(header + bytes(20))

    def test_tsrequest_without_ntlm_or_ntlm_oid_is_refused(self):
        client = self.connect(self.session)
        with self.assertRaises(ValueError):
            client.write(ts_request(6, b"\x30\x03\x02\x01\x01"))

    def test_negoex_first_gets_an_offer_for_ntlm(self):
        client = self.connect(self.session)
        client.write(ts_request(6, spnego_init()))
        plain, _ = client.read()
        token = parse_ts(plain)["token"]
        self.assertIn(NTLM_OID, token)
        self.assertNotIn(NTLM, token)
        self.assertEqual(self.logins, [])

    def test_long_der_lengths_work(self):
        for pub_size in (0, 300):
            session = self.new_session()
            result = login(session.feed, "prova", pub_size=pub_size)
            self.assertEqual(result["error"], LOGON_FAILURE, pub_size)

    def test_versions(self):
        for version in (2, 3, 5, 6):
            session = self.new_session()
            result = login(session.feed, "prova", version=version)
            self.assertTrue(session.closed, version)
            if version in (3, 6):
                self.assertEqual(result["raw"], ERROR_REPLY, version)
                self.assertEqual(result["error"], LOGON_FAILURE, version)
            else:
                self.assertEqual(result["raw"], b"", version)
                self.assertIsNone(result["error"], version)
                self.assertTrue(result["closed"], version)
        self.assertEqual(len(self.logins), 4)

    def test_eight_requests_without_login_then_close(self):
        client = self.connect(self.session)
        for round_no in range(1, 9):
            client.write(ts_request(6, ntlm_type1()))
            plain, _ = client.read()
            self.assertTrue(plain, f"round {round_no} was not answered")
            self.assertEqual(self.session.closed, round_no == 8, f"round {round_no}")
        self.assertEqual(self.logins, [])

    def test_login_just_before_close_is_recorded(self):
        # The login TSRequest and the TLS close_notify (or junk) come in one
        # feed, or in two. Either way the login must be recorded.
        for ending in ("close_notify", "junk"):
            for joined in (True, False):
                with self.subTest(ending=ending, joined=joined):
                    before = len(self.logins)
                    session = self.new_session()
                    client = self.connect(session)
                    client.write(ts_request(6, ntlm_type1()))
                    client.read()
                    client.tls.write(ts_request(6, ntlm_type3("prova", bytes(24))))
                    first = client.out.read()
                    if ending == "close_notify":
                        try:  # sends our close_notify, then waits for the peer's
                            client.tls.unwrap()
                        except ssl.SSLWantReadError:
                            pass
                        tail = client.out.read()
                    else:
                        tail = b"\x17\x03\x03\x00\x05hello"
                    if joined:
                        session.feed(first + tail)
                    else:
                        session.feed(first)
                        session.feed(tail)
                    self.assertTrue(session.closed)
                    self.assertEqual(len(self.logins) - before, 1)

    def test_secrets_stay_out_of_output_and_errors(self):
        buf = io.StringIO()
        handler = logging.StreamHandler(buf)
        root = logging.getLogger()
        level = root.level
        root.addHandler(handler)
        root.setLevel(logging.DEBUG)
        try:
            with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
                result = login(self.session.feed, "prova")
                for data in (tpkt(bytes(30), length=4097), b"\x02\x00\x00\x0b" + bytes(7)):
                    with self.assertRaises(ALLOWED) as caught:
                        self.new_session().feed(data)
                    self.assertNotIn(data[4:].hex(), str(caught.exception))
        finally:
            root.removeHandler(handler)
            root.setLevel(level)
        text = buf.getvalue()
        self.assertEqual(len(self.logins), 1)
        for secret in (result["challenge"], result["proof"]):
            self.assertNotIn(secret.hex(), text)
            self.assertNotIn(secret.hex().upper(), text)

    def test_tls_junk_closes_without_raising(self):
        for junk in (b"\x17\x03\x03\x00\x05hello", b"\x00" * 64,
                     b"\x16\x03\x01\x00\x05" + b"\xff" * 5):
            with self.subTest(junk=junk[:5].hex()):
                session = self.new_session()
                session.feed(x224(None, 0x02))
                session.feed(junk)
                self.assertTrue(session.closed)

    def test_fuzz_only_value_or_struct_errors(self):
        rnd = random.Random(20240601)
        valid = [x224(b"alice", 0x0B), x224(None, 0x02), x224(None, None),
                 x224(b"u", 0x09), x224(b"x" * 100, 0x08)]
        for _ in range(1500):
            session = winrdp.Session("DESKTOP-TEST", CONTEXT, lambda _u: None, lambda _w: None)
            if rnd.random() < 0.3:
                blob = bytes(rnd.getrandbits(8) for _ in range(rnd.randint(0, 40)))
            else:
                blob = mutate(rnd, rnd.choice(valid))
            cuts = sorted(rnd.randint(0, len(blob)) for _ in range(rnd.randint(0, 3)))
            pieces, last = [], 0
            for cut in cuts + [len(blob)]:
                pieces.append(blob[last:cut])
                last = cut
            try:
                for piece in pieces:
                    session.feed(piece)
                    if session.closed:
                        break
            except ALLOWED:
                pass
        for _ in range(80):
            session = winrdp.Session("DESKTOP-TEST", CONTEXT, lambda _u: None, lambda _w: None)
            try:
                client = Client(session.feed)
                client.open(x224(None, 0x0B), CONFIRM_EX)
                client.write(mutate(rnd, ts_request(6, ntlm_type1())))
            except ALLOWED:
                pass


class CertificateTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.mkdtemp(prefix="winrdp-cert-")
        self.path = os.path.join(self.directory, "rdp.pem")

    def tearDown(self):
        shutil.rmtree(self.directory, ignore_errors=True)

    def load(self):
        with open(self.path, "rb") as handle:
            data = handle.read()
        return data, x509.load_pem_x509_certificate(data)

    def write_pem(self, name, days_before, days_after):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        now = datetime.now(timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=days_before))
            .not_valid_after(now + timedelta(days=days_after))
            .sign(key, hashes.SHA256())
        )
        pem = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ) + cert.public_bytes(serialization.Encoding.PEM)
        with open(self.path, "wb") as handle:
            handle.write(pem)

    @staticmethod
    def utc(cert, which):
        if hasattr(cert, "not_valid_after_utc"):
            return getattr(cert, "not_valid_" + which + "_utc")
        value = getattr(cert, "not_valid_" + which)
        return value.replace(tzinfo=timezone.utc)

    @staticmethod
    def common_name(cert):
        return cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value

    def test_created_certificate_has_the_pinned_fields(self):
        winrdp_cert.ensure_certificate(self.path, "DESKTOP-TEST")
        data, cert = self.load()
        self.assertIn(b"PRIVATE KEY", data)
        self.assertEqual(cert.subject, cert.issuer)
        self.assertEqual(len(cert.subject), 1)
        self.assertEqual(self.common_name(cert), "DESKTOP-TEST")
        self.assertEqual(cert.public_key().key_size, 2048)
        self.assertEqual(cert.signature_hash_algorithm.name, "sha256")
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        self.assertEqual(list(eku), [ExtendedKeyUsageOID.SERVER_AUTH])
        usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        self.assertTrue(usage.key_encipherment)
        self.assertTrue(usage.data_encipherment)
        before, after = self.utc(cert, "before"), self.utc(cert, "after")
        now = datetime.now(timezone.utc)
        self.assertLess(abs(before - (now - timedelta(days=1))), timedelta(minutes=5))
        self.assertLess(abs((after - before) - timedelta(days=182)), timedelta(minutes=1))
        winrdp.make_context(self.path)  # the server must be able to load it

    def test_reused_when_unchanged(self):
        winrdp_cert.ensure_certificate(self.path, "DESKTOP-TEST")
        first, _ = self.load()
        winrdp_cert.ensure_certificate(self.path, "DESKTOP-TEST")
        second, _ = self.load()
        self.assertEqual(first, second)

    def test_kept_with_more_than_seven_days_left(self):
        self.write_pem("DESKTOP-TEST", 1, 30)
        before, _ = self.load()
        winrdp_cert.ensure_certificate(self.path, "DESKTOP-TEST")
        after, _ = self.load()
        self.assertEqual(before, after)

    def test_renewed_with_less_than_seven_days_left(self):
        self.write_pem("DESKTOP-TEST", 10, 3)
        before, _ = self.load()
        winrdp_cert.ensure_certificate(self.path, "DESKTOP-TEST")
        after, cert = self.load()
        self.assertNotEqual(before, after)
        left = self.utc(cert, "after") - datetime.now(timezone.utc)
        self.assertGreater(left, timedelta(days=170))

    def test_renewed_for_another_name(self):
        winrdp_cert.ensure_certificate(self.path, "DESKTOP-TEST")
        winrdp_cert.ensure_certificate(self.path, "OTHER-PC")
        _, cert = self.load()
        self.assertEqual(self.common_name(cert), "OTHER-PC")

    def test_unreadable_file_is_replaced(self):
        with open(self.path, "wb") as handle:
            handle.write(b"not a certificate")
        winrdp_cert.ensure_certificate(self.path, "DESKTOP-TEST")
        _, cert = self.load()
        self.assertEqual(self.common_name(cert), "DESKTOP-TEST")

    def test_only_the_pem_file_is_left_behind(self):
        winrdp_cert.ensure_certificate(self.path, "DESKTOP-TEST")
        self.assertEqual(os.listdir(self.directory), ["rdp.pem"])

    @unittest.skipIf(os.name == "nt", "file modes do not apply on Windows")
    def test_file_mode_is_0600(self):
        winrdp_cert.ensure_certificate(self.path, "DESKTOP-TEST")
        self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o600)


def run_client(host, port, user):
    sock = socket.create_connection((host, int(port)), timeout=3)
    sock.settimeout(0.5)

    def send(data):
        sock.sendall(data)
        got = b""
        while True:
            try:
                chunk = sock.recv(65536)
            except socket.timeout:
                return got
            if not chunk:
                return got
            got += chunk

    try:
        result = login(send, user)
    finally:
        sock.close()
    print(f"Nome del computer nella challenge: {result['computer']}")
    code = result["error"]
    if code is None:
        print("Codice finale: nessuna risposta (connessione chiusa)")
    else:
        print(f"Codice finale: 0x{code:08X}")


if __name__ == "__main__":
    if sys.argv[1:2] == ["client"]:
        if len(sys.argv) != 5:
            sys.exit("Uso: python test_winrdp.py client HOST PORTA UTENTE")
        run_client(sys.argv[2], sys.argv[3], sys.argv[4])
    else:
        unittest.main()
