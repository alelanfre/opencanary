import importlib
import struct
import sys
import types
import unittest
from unittest import mock

import winnbt
from test_winsmb import HELLO, authenticate, negotiate, setup

NAME = "DESKTOP-TEST"
LOGIN_FIELDS = {"DOMAIN", "USERNAME", "WORKSTATION"}


def encoded(name, suffix=0x20):
    raw = name.ljust(15)[:15].encode() + bytes([suffix])
    letters = b"".join(bytes([0x41 + (c >> 4), 0x41 + (c & 15)]) for c in raw)
    return b"\x20" + letters + b"\0"


def request(called, calling="TEST", called_suffix=0x20):
    body = encoded(called, called_suffix) + encoded(calling, 0)
    return struct.pack(">BBH", 0x81, 0, len(body)) + body


def smb(message):
    return struct.pack(">BBH", 0, 0, len(message)) + message


def session(seen=None):
    return winnbt.Session(NAME, (seen if seen is not None else []).append)


class ReferenceAnswersTest(unittest.TestCase):
    """Bytes from the real Windows 11 reference (windows-vero.txt) and its probes."""

    def answer(self, *chunks):
        s = session()
        return s.feed(b"".join(chunks)), s

    def test_right_name_with_server_suffix_opens_the_session(self):
        out, s = self.answer(request(NAME))
        self.assertEqual(out, bytes.fromhex("82000000"))
        self.assertFalse(s.closed)

    def test_right_name_then_smb_negotiation_answers_as_smb(self):
        out, s = self.answer(request(NAME), smb(negotiate(0x210)))
        self.assertEqual(out[:4], bytes.fromhex("82000000"))
        self.assertEqual(out[4], 0)  # a session message comes back
        self.assertEqual(out[8:12], b"\xfeSMB")
        self.assertFalse(s.closed)

    def test_smbserver_is_refused_and_closed(self):
        out, s = self.answer(request("*SMBSERVER"))
        self.assertEqual(out.hex(), "8300000182")
        self.assertTrue(s.closed)

    def test_wrong_name_is_refused_and_closed(self):
        out, s = self.answer(request("NONESISTE"))
        self.assertEqual(out.hex(), "8300000182")
        self.assertTrue(s.closed)

    def test_right_name_with_workstation_suffix_is_refused(self):
        out, s = self.answer(request(NAME, called_suffix=0x00))
        self.assertEqual(out.hex(), "8300000180")
        self.assertTrue(s.closed)

    def test_text_before_any_session_gets_8f_after_the_header(self):
        out, s = self.answer(b"GET ")
        self.assertEqual(out.hex(), "830000018f")
        self.assertTrue(s.closed)

    def test_smb_before_any_session_gets_8f(self):
        out, s = self.answer(smb(negotiate(0x210)))
        self.assertEqual(out.hex(), "830000018f")
        self.assertTrue(s.closed)

    def test_short_request_gets_8f(self):
        out, s = self.answer(b"\x81\0\0\x04abcd")
        self.assertEqual(out.hex(), "830000018f")
        self.assertTrue(s.closed)

    def test_oversized_request_is_refused_from_its_header_alone(self):
        out, s = self.answer(b"\x81\0\x01\x00")
        self.assertEqual(out.hex(), "830000018f")
        self.assertTrue(s.closed)

    def test_keepalive_is_silent_before_and_inside_a_session(self):
        out, s = self.answer(b"\x85\0\0\0")
        self.assertEqual(out, b"")
        self.assertFalse(s.closed)
        out, s = self.answer(request(NAME), b"\x85\0\0\0")
        self.assertEqual(out, bytes.fromhex("82000000"))
        self.assertFalse(s.closed)

    def test_unknown_type_inside_a_session_resets(self):
        s = session()
        s.feed(request(NAME))
        with self.assertRaises(ValueError):
            s.feed(b"\x99\0\0\0")

    def test_second_request_inside_a_session_resets(self):
        s = session()
        s.feed(request(NAME))
        with self.assertRaises(ValueError):
            s.feed(request(NAME))

    def test_oversized_session_message_resets(self):
        s = session()
        s.feed(request(NAME))
        with self.assertRaises(ValueError):
            s.feed(b"\x00\x01\x00\x01")


class FramingTest(unittest.TestCase):
    def test_bytes_one_at_a_time_give_the_same_answer(self):
        data = request(NAME) + smb(negotiate(0x210))
        whole = session().feed(data)
        s, pieces = session(), bytearray()
        for byte in data:
            pieces += s.feed(bytes([byte]))
        # The SMB answer carries a clock value, so compare its size and its start.
        self.assertEqual(len(pieces), len(whole))
        self.assertEqual(bytes(pieces[:8]), whole[:8])
        self.assertFalse(s.closed)

    def test_several_messages_in_one_chunk_all_answered(self):
        data = request(NAME) + b"\x85\0\0\0" * 3 + smb(negotiate(0x210))
        out = session().feed(data)
        self.assertTrue(out.startswith(bytes.fromhex("82000000")))
        self.assertEqual(out.count(b"\xfeSMB"), 1)

    def test_keepalive_flood_is_capped(self):
        s = session()
        s.feed(request(NAME))
        with self.assertRaises(ValueError):
            s.feed(b"\x85\0\0\0" * (winnbt.MAX_MESSAGES + 1))


class NameTest(unittest.TestCase):
    def test_names_are_read_back_for_the_log(self):
        s = session()
        s.feed(request("DESKTOP-TEST", calling="CASA-PC"))
        self.assertEqual(s.called, "DESKTOP-TEST")
        self.assertEqual(s.calling, "CASA-PC")

    def test_names_without_letters_in_range_are_refused(self):
        s = session()
        bad = b"\x20" + b"Z" * 32 + b"\0" + encoded("TEST", 0)
        out = s.feed(struct.pack(">BBH", 0x81, 0, len(bad)) + bad)
        self.assertEqual(out.hex(), "830000018f")
        self.assertEqual(s.called, "")

    def test_names_are_printable_text(self):
        s = session()
        s.feed(request("A\x01B"))
        self.assertEqual(s.called, "A?B")


class LoginTest(unittest.TestCase):
    def test_login_inside_the_session_is_reported_without_proofs(self):
        seen = []
        s = session(seen)
        s.feed(request(NAME) + smb(negotiate(0x210)) + smb(setup(HELLO)))
        s.feed(smb(setup(authenticate("prova"))))
        self.assertEqual(len(seen), 1)
        self.assertEqual(set(seen[0]), LOGIN_FIELDS)
        self.assertEqual(seen[0]["USERNAME"], "prova")


def module():
    """winnbt_module without installing twisted or opencanary: only base classes are faked."""
    names = ["opencanary", "opencanary.modules", "opencanary.modules.resource_limits", "twisted",
             "twisted.application", "twisted.internet", "twisted.internet.protocol"]
    fakes = {name: types.ModuleType(name) for name in names}
    fakes["opencanary.modules"].CanaryService = type("CanaryService", (), {})
    fakes["opencanary.modules.resource_limits"].BoundedConnectionFactory = None
    fakes["twisted.application"].internet = None
    fakes["twisted.internet.protocol"].Factory = type("Factory", (), {})
    fakes["twisted.internet.protocol"].Protocol = type("Protocol", (), {})
    with mock.patch.dict(sys.modules, fakes):
        sys.modules.pop("winnbt_module", None)
        loaded = importlib.import_module("winnbt_module")
        sys.modules.pop("winnbt_module", None)
    return loaded


def connected(cls, port=139):
    protocol = cls()
    protocol.factory = mock.Mock(computer=NAME)
    protocol.transport = mock.Mock()
    protocol.transport.getHost.return_value = mock.Mock(host="192.168.1.20", port=port)
    protocol.transport.getPeer.return_value = mock.Mock(host="192.168.1.9", port=51000)
    protocol.connectionMade()
    return protocol


def logged(protocol, logtype):
    return [c for c in protocol.factory.log.call_args_list if c.kwargs.get("logtype") == logtype]


class NetBIOSProtocolTest(unittest.TestCase):
    def setUp(self):
        self.mod = module()

    def test_one_names_event_on_a_normal_close(self):
        p = connected(self.mod.WinNBTProtocol)
        p.dataReceived(request(NAME, calling="CASA-PC"))
        p.connectionLost(None)
        events = logged(p, 99006)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].args[0], {"CALLED": NAME, "CALLING": "CASA-PC"})
        self.assertEqual(events[0].kwargs["dst_port"], 139)

    def test_one_names_event_after_a_reset(self):
        p = connected(self.mod.WinNBTProtocol)
        p.dataReceived(request(NAME))
        p.dataReceived(b"\x99\0\0\0")
        p.transport.abortConnection.assert_called_once()
        p.connectionLost(None)
        events = logged(p, 99006)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].args[0]["CALLED"], NAME)

    def test_names_event_even_when_the_peer_is_gone(self):
        p = connected(self.mod.WinNBTProtocol)
        p.transport.getPeer.side_effect = RuntimeError("gone")
        p.connectionLost(None)
        events = logged(p, 99006)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].kwargs["src_host"], "192.168.1.9")

    def test_login_event_has_only_identity_fields(self):
        p = connected(self.mod.WinNBTProtocol)
        p.dataReceived(request(NAME) + smb(negotiate(0x210)) + smb(setup(HELLO)))
        p.dataReceived(smb(setup(authenticate("prova"))))
        events = logged(p, 99001)
        self.assertEqual(len(events), 1)
        self.assertEqual(set(events[0].args[0]), LOGIN_FIELDS | {"DIALECT"})
        self.assertEqual(events[0].kwargs["dst_port"], 139)

    def test_delivery_port_hangs_up_at_the_first_bytes(self):
        p = connected(self.mod.WinDOProtocol, port=7680)
        p.dataReceived(b"GET / HTTP/1.0\r\n\r\n")
        p.transport.loseConnection.assert_called_once()
        p.transport.abortConnection.assert_not_called()
        p.connectionLost(None)
        events = logged(p, 99009)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].args[0], {})
        self.assertEqual(events[0].kwargs["dst_port"], 7680)

    def test_silent_delivery_connection_logs_once(self):
        p = connected(self.mod.WinDOProtocol, port=7680)
        p.connectionLost(None)
        self.assertEqual(len(logged(p, 99009)), 1)
        p.transport.loseConnection.assert_not_called()


if __name__ == "__main__":
    unittest.main()
