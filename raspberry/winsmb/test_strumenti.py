"""Tests for strumenti.py: naming the tool behind a connection.

  cd raspberry/winsmb && python -B -m unittest test_strumenti

Runs without Twisted. The RDP side is in test_winrdp.py.
"""

import os
import struct
import unittest

import strumenti
import winsmb
from test_winsmb import HELLO, header, negotiate, setup

PROOF = b"NTPROOF!" * 3  # a fake password proof, easy to spot
VERSION_11 = struct.pack("<BBH", 10, 0, 26100) + bytes(4)


def ntlm3(user="prova", workstation="PC-1", domain="CASA", version=None):
    """NTLM type 3 (login) as a client sends it. version=None: no version."""
    data, fields = b"", b""
    base = 72 if version else 64
    for text in (domain, user, workstation):
        raw = text.encode("utf-16-le")
        fields += struct.pack("<HHI", len(raw), len(raw), base + len(data))
        data += raw
    flags = 0x00000001 | (0x02000000 if version else 0)
    head = (
        winsmb.NTLM + struct.pack("<I", 3) + bytes(16) + fields + bytes(8)
        + struct.pack("<I", flags)
    )
    return head + (version or b"") + data


class SshClientTest(unittest.TestCase):
    def test_known_clients(self):
        cases = {
            "SSH-2.0-libssh_0.9.6": "libssh (spesso Hydra)",
            "SSH-2.0-libssh2_1.10.0": "libssh2",
            "SSH-2.0-paramiko_3.4.0": "Paramiko",
            "SSH-2.0-PuTTY_Release_0.78": "PuTTY",
            "SSH-2.0-OpenSSH_9.5": "OpenSSH (ssh del sistema)",
            "SSH-2.0-Go": "Go",
            "SSH-2.0-AsyncSSH_2.14.0": "AsyncSSH",
            "SSH-2.0-JSCH-0.1.54": "JSCH",
            "SSH-2.0-WinSCP_release_6.3": "WinSCP",
        }
        for version, name in cases.items():
            with self.subTest(version=version):
                self.assertEqual(strumenti.ssh_client(version), name)

    def test_bytes_accepted_and_prefix_is_exact(self):
        self.assertEqual(strumenti.ssh_client(b"SSH-2.0-paramiko_3.4"), "Paramiko")
        self.assertIsNone(strumenti.ssh_client("ssh-2.0-Go"))  # the SSH- prefix is exact

    def test_unknown_or_not_ssh_is_none(self):
        for value in ("SSH-2.0-Unknown_1", "SSH-2.0", "HTTP/1.1", "", "SSH-2.0-"):
            self.assertIsNone(strumenti.ssh_client(value))

    def test_hostile_input_never_raises(self):
        for value in (None, 12, b"\xff" * 5000, "SSH-2.0-" + "a" * 100000, object()):
            result = strumenti.ssh_client(value)
            self.assertTrue(result is None or len(result) < 60)


class SmbClientTest(unittest.TestCase):
    def test_tool_named_in_the_first_message(self):
        first = negotiate(0x302)
        self.assertIsNone(strumenti.smb_client(None, (0x302,), first))
        self.assertEqual(
            strumenti.smb_client(None, (0x302,), first + b"Samba"), "smbclient (Samba)"
        )
        self.assertEqual(
            strumenti.smb_client(None, (), "NMAP".encode("utf-16-le")), "Nmap"
        )

    def test_windows_version_from_ntlm(self):
        token = ntlm3(version=VERSION_11)
        self.assertEqual(strumenti.smb_client(token, (0x311,), b""), "Windows 11 (26100)")
        win10 = ntlm3(version=struct.pack("<BBH", 10, 0, 19045) + bytes(4))
        self.assertEqual(strumenti.smb_client(win10, (), b""), "Windows 10 (19045)")

    def test_impacket_guess_when_version_and_workstation_are_missing(self):
        self.assertEqual(strumenti.smb_client(ntlm3(workstation=""), (), b""), "forse Impacket")
        zero = ntlm3(workstation="", version=bytes(8))
        self.assertEqual(strumenti.smb_client(zero, (), b""), "forse Impacket")

    def test_no_guess_when_workstation_is_set(self):
        self.assertIsNone(strumenti.smb_client(ntlm3(workstation="PC-TEST"), (), b""))

    def test_hostile_input_never_raises(self):
        for token in (b"", b"NTLMSSP\0", b"NTLMSSP\0" + bytes(200), b"\x00" * 9):
            self.assertIsNone(strumenti.smb_client(token, (), b""))
        bad = winsmb.NTLM + struct.pack("<I", 3) + struct.pack("<HHI", 60000, 60000, 2**31)
        self.assertIn(strumenti.smb_client(bad, (), b""), (None, "forse Impacket"))
        self.assertIsNone(strumenti.smb_client(None, (), None))


class RdpClientTest(unittest.TestCase):
    def test_tool_named_in_the_cookie(self):
        self.assertEqual(strumenti.rdp_client("hydra", 0x0B, None), "Hydra")
        self.assertEqual(strumenti.rdp_client("Ncrack-user", 0, None), "Ncrack")
        self.assertIsNone(strumenti.rdp_client("alice", 0x0B, None))
        self.assertIsNone(strumenti.rdp_client(None, None, None))

    def test_impacket_guess_from_login(self):
        self.assertEqual(
            strumenti.rdp_client("alice", 0x0B, ntlm3(workstation="")), "forse Impacket"
        )

    def test_protocols_as_text(self):
        self.assertEqual(strumenti.rdp_protocols(0), "RDP vecchio")
        self.assertEqual(strumenti.rdp_protocols(1), "TLS")
        self.assertEqual(strumenti.rdp_protocols(3), "NLA")
        self.assertEqual(strumenti.rdp_protocols(8), "NLA")
        self.assertIsNone(strumenti.rdp_protocols(None))


class DialectTest(unittest.TestCase):
    def test_names(self):
        self.assertEqual(strumenti.dialect_name(0x311), "3.1.1")
        self.assertEqual(strumenti.dialect_name(0x202), "2.0.2")
        self.assertEqual(strumenti.dialect_name(0x2FF), "2.???")
        self.assertEqual(strumenti.dialect_name(None), "")


class SmbHintTest(unittest.TestCase):
    """What winsmb.Session remembers for the log, without changing any byte."""

    def test_smb1_only_is_a_hint(self):
        session = winsmb.Session("DESKTOP-TEST", lambda _w: None)
        with self.assertRaises(ValueError):
            session.reply(b"\xffSMB\x72" + bytes(27) + b"\x02NT LM 0.12\0")
        self.assertEqual(session.hint, "SMB1")

    def test_old_greeting_that_offers_smb2_is_an_ordinary_client(self):
        for offer in (b"\x02SMB 2.???\0", b"\x02NT LM 0.12\0\x02SMB 2.002\0"):
            session = winsmb.Session("DESKTOP-TEST", lambda _w: None)
            self.assertTrue(session.reply(b"\xffSMB\x72" + bytes(27) + offer))
            self.assertEqual(session.hint, "dialetti")

    def test_negotiate_then_leave_is_dialetti(self):
        session = winsmb.Session("DESKTOP-TEST", lambda _w: None)
        session.reply(negotiate(0x302))
        self.assertEqual(session.hint, "dialetti")
        self.assertEqual(session.offered, (0x302,))

    def test_foreign_bytes_are_estraneo(self):
        session = winsmb.Session("DESKTOP-TEST", lambda _w: None)
        with self.assertRaises(ValueError):
            session.reply(b"GET / HTTP/1.1\r\n" + bytes(60))
        self.assertEqual(session.hint, "estraneo")

    def test_first_hint_is_kept(self):
        session = winsmb.Session("DESKTOP-TEST", lambda _w: None)
        session.reply(negotiate(0x302))
        with self.assertRaises(ValueError):
            session.reply(b"\xffSMB\x72" + bytes(27) + b"\x02SMB 2.002\0")
        self.assertEqual(session.hint, "dialetti")

    def test_login_sets_the_client(self):
        logins = []
        session = winsmb.Session("DESKTOP-TEST", logins.append)
        session.reply(negotiate(0x311))
        session.reply(setup(HELLO))
        session.reply(setup(ntlm3(version=VERSION_11)))
        self.assertEqual(session.client, "Windows 11 (26100)")
        self.assertEqual(logins, [{"DOMAIN": "CASA", "USERNAME": "prova", "WORKSTATION": "PC-1"}])


class PrivacyFlowTest(unittest.TestCase):
    """Event 257: every value the code can log, checked after a full login."""

    def test_no_proof_or_challenge_in_anything_logged(self):
        logged = []
        session = winsmb.Session("DESKTOP-TEST", logged.append)
        session.reply(negotiate(0x311))
        challenge = session.reply(setup(HELLO))
        nonce = challenge[challenge.index(winsmb.NTLM) + 24 : challenge.index(winsmb.NTLM) + 32]
        session.reply(setup(ntlm3(version=VERSION_11)))
        events = [dict(who, CLIENT=session.client or "", DIALECT=strumenti.dialect_name(session.dialect))
                  for who in logged] + [session.hint or "", session.client or ""]
        text = repr(events).encode("utf-8", "replace")
        self.assertNotIn(PROOF, text)
        self.assertNotIn(PROOF.hex().encode(), text.lower())
        self.assertNotIn(nonce.hex().encode(), text.lower())
        self.assertNotIn(nonce, text)


if __name__ == "__main__":
    unittest.main()
