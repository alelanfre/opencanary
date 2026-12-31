import os
import random
import struct
import unittest

import winsmb


def header(command, session=0):
    return struct.pack(
        "<4sHHIHHIIQIIQ16x", b"\xfeSMB", 64, 1, 0, command, 1, 0, 0, 5, 0, 0, session
    )


def negotiate(*dialects):
    body = struct.pack("<HHHHI16x", 36, len(dialects), 1, 0, 0x7F)
    names = struct.pack(f"<{len(dialects)}H", *dialects)
    if 0x311 not in dialects:
        return header(0) + body + bytes(8) + names
    offset = 100 + len(names)
    padding = -offset % 8
    hashes = struct.pack("<HHI", 1, 38, 0) + struct.pack("<HHH", 1, 32, 1) + bytes(34)
    ciphers = struct.pack("<HHI", 2, 6, 0) + struct.pack("<HHH", 2, 2, 1)
    place = struct.pack("<IHH", offset + padding, 2, 0)
    return header(0) + body + place + names + bytes(padding) + hashes + ciphers


def setup(token):
    return header(1) + struct.pack("<HBBIIHHQ", 25, 0, 1, 0, 0, 88, len(token), 0) + token


def authenticate(user, domain="CASA", workstation="PC-1"):
    data, fields = b"", b""
    for text in (domain, user, workstation):
        raw = text.encode("utf-16-le")
        fields += struct.pack("<HHI", len(raw), len(raw), 64 + len(data))
        data += raw
    return (
        winsmb.NTLM + struct.pack("<I", 3) + bytes(16) + fields + bytes(8)
        + struct.pack("<I", 1) + data
    )


HELLO = winsmb.NTLM + struct.pack("<II", 1, 0xE2088297) + bytes(24)


def status(answer):
    return struct.unpack_from("<I", answer, 8)[0]


class WinSMBTest(unittest.TestCase):
    def test_der_lengths_are_minimal(self):
        for size, prefix in ((127, "047f"), (128, "048180"), (256, "04820100")):
            self.assertTrue(
                winsmb._der(4, bytes(size)).startswith(bytes.fromhex(prefix + "00"))
            )

    def setUp(self):
        self.seen = []
        self.session = winsmb.Session("DESKTOP-TEST", self.seen.append)

    def test_challenge_flags_match_a_real_windows_11(self):
        for client, server in (
            (0xE2088297, 0xE28A8215),
            (0xE20882B7, 0xE28A8235),
            (0xFFFFFFFF, 0xE29A8275),
        ):
            answer = winsmb.ntlm_challenge(client, "X")
            self.assertEqual(struct.unpack_from("<I", answer, 20)[0], server)

    def test_login_is_recorded_and_refused(self):
        answer = self.session.reply(negotiate(0x202, 0x311))
        self.assertEqual(struct.unpack_from("<H", answer, 68)[0], 0x311)
        answer = self.session.reply(setup(HELLO))
        self.assertEqual(status(answer), winsmb.MORE_PROCESSING)
        self.assertIn("DESKTOP-TEST".encode("utf-16-le"), answer)
        answer = self.session.reply(setup(authenticate("prova")))
        self.assertEqual(status(answer), winsmb.LOGON_FAILURE)
        self.assertEqual(
            self.seen,
            [{"DOMAIN": "CASA", "USERNAME": "prova", "WORKSTATION": "PC-1"}],
        )

    def test_anonymous_is_refused(self):
        self.session.reply(negotiate(0x302))
        answer = self.session.reply(setup(authenticate("")))
        self.assertEqual(status(answer), winsmb.ACCESS_DENIED)

    def test_no_other_command_works(self):
        self.session.reply(negotiate(0x302))
        for command in range(2, 19):
            if command != winsmb.CANCEL:
                answer = self.session.reply(header(command) + bytes(64))
                self.assertEqual(status(answer), winsmb.SESSION_DELETED)

    def test_old_clients(self):
        smb1 = b"\xffSMB\x72" + bytes(30)
        answer = self.session.reply(smb1 + b"\x02NT LM 0.12\0\x02SMB 2.???\0")
        self.assertEqual(struct.unpack_from("<H", answer, 68)[0], 0x2FF)
        self.assertEqual(status(self.session.reply(negotiate(0x210))), 0)
        with self.assertRaises(ValueError):
            winsmb.Session("X", print).reply(smb1 + b"\x02NT LM 0.12\0")

    def test_hostile_input_only_raises_expected_errors(self):
        random.seed(1)
        good = [negotiate(0x202, 0x311), setup(HELLO), setup(authenticate("a"))]
        for _ in range(20000):
            session = winsmb.Session("X", lambda who: None)
            if random.random() < 0.7:
                session.reply(good[0])
            message = bytearray(random.choice(good))
            for _ in range(random.randint(1, 6)):
                message[random.randrange(4, len(message))] = random.choice(
                    (0, 1, 0x7F, 0xFF, os.urandom(1)[0])
                )
            message = bytes(message[: random.randint(4, len(message))])
            try:
                answer = session.reply(message)
            except (ValueError, struct.error):
                continue
            self.assertLess(len(answer or b""), 1000)


if __name__ == "__main__":
    unittest.main()
