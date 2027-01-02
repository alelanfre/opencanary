"""Hostile-input tests for winsmb.py and winrdp.py.

Random damage to valid client messages, login bytes delivered in pieces,
size limits, and the privacy of the NTLM proof. Every random source is
random.Random(seed), so each run is the same.

  cd raspberry/winsmb && python -B -m unittest test_ostile
"""

import importlib
import os
import random
import shutil
import struct
import sys
import tempfile
import types
import unittest
from unittest import mock

import winrdp
import winsmb
import winrdp_cert
from test_winrdp import (
    CONFIRM_EX,
    Client,
    login,
    ntlm_type1,
    ntlm_type3,
    spnego_init,
    spnego_resp,
    ts_request,
    x224,
)
from test_winsmb import HELLO, authenticate, header, negotiate, setup
from winrdp import MAX_TPKT, MAX_TSREQUEST

ALLOWED = (ValueError, struct.error)
PROOF = b"NTPROOF!" * 3  # 24 bytes, easy to spot in any output
IDENTITY = {"DOMAIN": "CASA", "USERNAME": "prova", "WORKSTATION": "PC-1"}

CONTEXT = None
_directories = []


def setUpModule():
    global CONTEXT
    directory = tempfile.mkdtemp(prefix="ostile-test-")
    _directories.append(directory)
    path = os.path.join(directory, "rdp.pem")
    winrdp_cert.ensure_certificate(path, "DESKTOP-TEST")
    CONTEXT = winrdp.make_context(path)


def tearDownModule():
    for directory in _directories:
        shutil.rmtree(directory, ignore_errors=True)


def damage(rnd, data):
    """One to four changes: bit flips, cuts, or inserted bytes."""
    data = bytearray(data)
    for _ in range(rnd.randint(1, 4)):
        roll = rnd.random()
        if roll < 0.5 and data:
            data[rnd.randrange(len(data))] ^= 1 << rnd.randrange(8)
        elif roll < 0.75 and data:
            del data[rnd.randrange(len(data)) :]
        else:
            at = rnd.randint(0, len(data))
            data[at:at] = bytes(rnd.getrandbits(8) for _ in range(rnd.randint(1, 8)))
    return bytes(data)


def new_rdp(logins=None):
    logins = [] if logins is None else logins
    return winrdp.Session("DESKTOP-TEST", CONTEXT, lambda _user: None, logins.append)


def tls_session():
    """An RDP session with X.224 and the TLS handshake done."""
    session = new_rdp()
    client = Client(session.feed)
    client.open(x224(None, 0x0B), CONFIRM_EX)
    return session, client


def tls_send(client, session, data):
    client.tls.write(data)
    return session.feed(client.out.read())


def cut_feeder(session, rnd):
    """Deliver bytes to the session in random pieces of 1 to 64 bytes."""

    def send(data):
        out, pos = [], 0
        while pos < len(data):
            step = rnd.randint(1, min(64, len(data) - pos))
            out.append(session.feed(data[pos : pos + step]))
            pos += step
        return b"".join(out)

    return send


def one_by_one(session):
    def send(data):
        return b"".join(session.feed(data[i : i + 1]) for i in range(len(data)))

    return send


class SMBDamageTest(unittest.TestCase):
    def test_damaged_smb_messages_only_raise_expected_errors(self):
        rnd = random.Random(126)
        first = [
            negotiate(0x202, 0x311),
            negotiate(0x302),
            negotiate(0x210),
            negotiate(0x311),
        ]
        later = [
            setup(HELLO),
            setup(authenticate("prova")),
            setup(ntlm_type3("prova", PROOF)),
            header(5) + bytes(40),
            header(12) + bytes(40),
        ]
        smb1 = b"\xffSMB\x72" + bytes(30) + b"\x02NT LM 0.12\0\x02SMB 2.???\0"
        answered = 0
        for _ in range(3000):
            session = winsmb.Session("DESKTOP-TEST", lambda who: None)
            steps = [rnd.choice(later)]
            if rnd.random() < 0.8:
                steps.insert(0, rnd.choice(first))
            if rnd.random() < 0.3:
                steps.append(rnd.choice(later))
            if rnd.random() < 0.1:
                steps.insert(0, smb1)
            for step in steps:
                try:
                    answer = session.reply(damage(rnd, step))
                except ALLOWED:
                    break
                self.assertTrue(answer is None or isinstance(answer, bytes))
                answered += answer is not None
        self.assertGreater(answered, 1000)


class RDPDamageTest(unittest.TestCase):
    def test_damaged_x224_request_only_raises_expected_errors(self):
        rnd = random.Random(127)
        valid = [
            x224(b"alice", 0x0B),
            x224(None, 0x02),
            x224(None, None),
            x224(b"u", 0x09),
            x224(b"x" * 100, 0x08),
        ]
        for _ in range(1500):
            try:
                answer = new_rdp().feed(damage(rnd, rnd.choice(valid)))
            except ALLOWED:
                continue
            self.assertIsInstance(answer, bytes)

    def test_damaged_credssp_inside_tls_only_raises_expected_errors(self):
        rnd = random.Random(1271)
        messages = [
            ts_request(6, spnego_init(ntlm_type1())),
            ts_request(6, spnego_resp(ntlm_type3("prova", PROOF)), pub=b"\x01" * 32),
        ]
        for _ in range(400):
            session, client = tls_session()
            try:
                for message in messages:
                    if rnd.random() < 0.8:
                        message = damage(rnd, message)
                    client.tls.write(message)
                    flight = client.out.read()
                    if rnd.random() < 0.2:  # damage the TLS records too
                        flight = damage(rnd, flight)
                    answer = session.feed(flight)
                    self.assertIsInstance(answer, bytes)
                    if session.closed:
                        break
            except ALLOWED:
                pass


class DeliveryTest(unittest.TestCase):
    def rdp_run(self, make_send):
        logins, requests = [], []
        session = winrdp.Session(
            "DESKTOP-TEST", CONTEXT, requests.append, logins.append
        )
        result = login(make_send(session), "prova")
        return logins, requests, result["error"], result["closed"]

    def test_rdp_login_in_pieces_is_recorded_the_same(self):
        whole = self.rdp_run(lambda session: session.feed)
        self.assertEqual(whole[0], [IDENTITY])
        self.assertEqual(whole[2], 0xC000006D)
        self.assertEqual(self.rdp_run(one_by_one), whole)
        for seed in range(12):
            with self.subTest(seed=seed):
                same = self.rdp_run(
                    lambda session: cut_feeder(session, random.Random(seed))
                )
                self.assertEqual(same, whole)


class LimitTest(unittest.TestCase):
    def test_x224_length_over_the_limit_is_refused(self):
        for size in (MAX_TPKT + 1, 0xFFFF):
            with self.subTest(size=size), self.assertRaises(ValueError):
                new_rdp().feed(b"\x03\x00" + struct.pack(">H", size))
        # exactly the limit is only waited for
        header_only = b"\x03\x00" + struct.pack(">H", MAX_TPKT)
        self.assertEqual(new_rdp().feed(header_only), b"")

    def test_x224_buffer_stays_within_limit_plus_one_read(self):
        session = new_rdp()
        stream = b"\x03\x00" + struct.pack(">H", MAX_TPKT) + bytes(MAX_TPKT - 4)
        for at in range(0, len(stream), 100):
            try:
                session.feed(stream[at : at + 100])
            except ALLOWED:
                break
            self.assertLessEqual(len(session._buf), MAX_TPKT + 100)

    def test_tsrequest_length_over_the_limit_is_refused(self):
        session, client = tls_session()
        exact = bytes([0x30, 0x83]) + (MAX_TSREQUEST - 5).to_bytes(3, "big")
        self.assertIsInstance(tls_send(client, session, exact), bytes)
        session, client = tls_session()
        over = bytes([0x30, 0x83]) + (MAX_TSREQUEST - 4).to_bytes(3, "big")
        with self.assertRaises(ValueError):
            tls_send(client, session, over)

    def test_credssp_buffer_stays_within_limit_plus_one_read(self):
        session, client = tls_session()
        piece = 1000
        stream = bytes([0x30, 0x83]) + (MAX_TSREQUEST - 5).to_bytes(3, "big")
        stream += bytes(MAX_TSREQUEST - 5)
        for at in range(0, len(stream), piece):
            try:
                tls_send(client, session, stream[at : at + piece])
            except ALLOWED:
                break
            self.assertLessEqual(len(session._app), MAX_TSREQUEST + piece)


class PrivacyTest(unittest.TestCase):
    def assert_no_proof(self, who):
        for value in who.values():
            for encoding in ("utf-8", "utf-16-le", "latin-1"):
                self.assertNotIn(PROOF, value.encode(encoding, "replace"))
        self.assertNotIn(PROOF.hex(), repr(who).lower())

    def test_smb_login_does_not_record_the_proof(self):
        seen = []
        session = winsmb.Session("DESKTOP-TEST", seen.append)
        session.reply(negotiate(0x302))
        session.reply(setup(ntlm_type3("prova", PROOF)))
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0]["USERNAME"], "prova")
        self.assert_no_proof(seen[0])

    def test_rdp_login_does_not_record_the_proof(self):
        logins = []
        session = new_rdp(logins)
        client = Client(session.feed)
        client.open(x224(None, 0x0B), CONFIRM_EX)
        client.write(ts_request(6, spnego_init(ntlm_type1())))
        client.read()
        client.write(
            ts_request(6, spnego_resp(ntlm_type3("prova", PROOF)), pub=b"\x01" * 32)
        )
        self.assertEqual(len(logins), 1)
        self.assertEqual(logins[0]["USERNAME"], "prova")
        self.assert_no_proof(logins[0])


def smb_protocol():
    """WinSMBProtocol without installing twisted or opencanary: only its base classes are faked."""
    names = ["opencanary", "opencanary.modules", "opencanary.modules.resource_limits", "twisted",
             "twisted.application", "twisted.internet", "twisted.internet.protocol"]
    fakes = {name: types.ModuleType(name) for name in names}
    fakes["opencanary.modules"].CanaryService = type("CanaryService", (), {})
    fakes["opencanary.modules.resource_limits"].BoundedConnectionFactory = None
    fakes["twisted.application"].internet = None
    fakes["twisted.internet.protocol"].Factory = type("Factory", (), {})
    fakes["twisted.internet.protocol"].Protocol = type("Protocol", (), {})
    with mock.patch.dict(sys.modules, fakes):
        sys.modules.pop("winsmb_module", None)
        module = importlib.import_module("winsmb_module")
        sys.modules.pop("winsmb_module", None)
    protocol = module.WinSMBProtocol()
    protocol.factory = mock.Mock(computer="DESKTOP-TEST")
    protocol.transport = mock.Mock()
    protocol.connectionMade()
    return protocol


class SmbLimitTest(unittest.TestCase):
    def test_smb_length_over_the_limit_is_refused(self):
        protocol = smb_protocol()
        protocol.dataReceived(struct.pack(">I", winsmb.MAX_MESSAGE + 1))
        protocol.transport.abortConnection.assert_called_once()

    def test_smb_buffer_stays_within_the_limit(self):
        protocol = smb_protocol()
        protocol.dataReceived(struct.pack(">I", winsmb.MAX_MESSAGE))
        for _ in range(100):
            protocol.dataReceived(b"\x00" * 4096)
            self.assertLess(len(protocol.buffer), winsmb.MAX_MESSAGE + 4 + 4096)
            if protocol.transport.abortConnection.called:
                break
        protocol.transport.abortConnection.assert_called()

    def test_smb_message_in_pieces_gets_one_answer(self):
        protocol = smb_protocol()
        message = negotiate(0x302)
        for byte in struct.pack(">I", len(message)) + message:
            protocol.dataReceived(bytes([byte]))
        self.assertEqual(protocol.transport.write.call_count, 1)
        protocol.transport.abortConnection.assert_not_called()


class SmbToolLogTest(unittest.TestCase):
    """What the SMB module logs about tools (events 99001 and 99008)."""

    def send(self, protocol, message):
        protocol.dataReceived(struct.pack(">I", len(message)) + message)

    def logged(self, protocol):
        return [(c.args[0], c.kwargs["logtype"]) for c in protocol.factory.log.call_args_list]

    def test_login_logs_client_and_dialect_and_never_the_proof(self):
        protocol = smb_protocol()
        self.send(protocol, negotiate(0x302) + b"Samba")
        self.send(protocol, setup(HELLO))
        self.send(protocol, setup(ntlm_type3("prova", PROOF)))
        events = self.logged(protocol)
        login = [data for data, kind in events if kind == 99001][0]
        self.assertEqual(login["CLIENT"], "smbclient (Samba)")
        self.assertEqual(login["DIALECT"], "3.0.2")
        self.assertNotIn(PROOF, repr(events).encode("utf-8", "replace"))
        protocol.connectionLost(None)
        self.assertNotIn(99008, [kind for _, kind in self.logged(protocol)])

    def test_negotiate_then_leave_logs_99008(self):
        protocol = smb_protocol()
        self.send(protocol, negotiate(0x302) + b"Samba")
        protocol.connectionLost(None)
        self.assertEqual(
            self.logged(protocol)[-1],
            ({"ACTION": "dialetti", "CLIENT": "smbclient (Samba)", "DIALECT": "3.0.2"}, 99008),
        )

    def test_closing_logs_with_the_ends_noted_at_connect_time(self):
        protocol = smb_protocol()
        self.send(protocol, negotiate(0x302) + b"Samba")
        protocol.transport.getHost.side_effect = AttributeError("transport gone")
        protocol.transport.getPeer.side_effect = AttributeError("transport gone")
        protocol.connectionLost(None)
        last = protocol.factory.log.call_args_list[-1]
        self.assertEqual(last.kwargs["logtype"], 99008)
        self.assertIn("src_host", last.kwargs)
        self.assertNotIn("transport", last.kwargs)

    def test_huge_length_from_foreign_bytes_logs_estraneo(self):
        protocol = smb_protocol()
        self.send(protocol, b"GET / HTTP/1.1\r\n" + bytes(60))  # read as a length: far too big
        protocol.transport.abortConnection.assert_called_once()
        protocol.connectionLost(None)
        data, kind = self.logged(protocol)[-1]
        self.assertEqual((kind, data["ACTION"]), (99008, "estraneo"))

    def test_foreign_bytes_log_estraneo_when_the_connection_closes(self):
        protocol = smb_protocol()
        self.send(protocol, b"GET / HTTP/1.1\r\n" + bytes(60))
        protocol.transport.abortConnection.assert_called_once()
        protocol.connectionLost(None)
        data, kind = self.logged(protocol)[-1]
        self.assertEqual((kind, data["ACTION"], data["CLIENT"], data["DIALECT"]), (99008, "estraneo", "", ""))


if __name__ == "__main__":
    unittest.main()
