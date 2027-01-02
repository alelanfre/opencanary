import base64
import hashlib
import struct
import unittest

import winssh


class Version(unittest.TestCase):
    def test_banner_is_windows_openssh(self):
        self.assertEqual(winssh.VERSION, "SSH-2.0-OpenSSH_for_Windows_9.5")

    def test_version_line_accepts_crlf_and_lf(self):
        self.assertEqual(winssh.ident_status(winssh.VERSION.encode() + b"\r\n"), "ok")
        self.assertEqual(winssh.ident_status(b"SSH-2.0-libssh_0.10\n"), "ok")

    def test_not_ssh_is_refused(self):
        self.assertEqual(winssh.ident_status(b"GET / HTTP/1.1\r\n"), "bad")
        self.assertEqual(winssh.ident_status(b"SSH-1.5-old\r\n"), "bad")
        self.assertEqual(winssh.ident_status(b"SSH-2.0-a\x00b\r\n"), "bad")

    def test_waits_for_the_line_then_refuses_long_ones(self):
        self.assertEqual(winssh.ident_status(b"SSH-2.0-abc"), "wait")
        self.assertEqual(winssh.ident_status(b"A" * 255), "wait")
        self.assertEqual(winssh.ident_status(b"A" * 256), "bad")
        self.assertEqual(winssh.ident_status(b"SSH-2.0-" + b"a" * 300 + b"\n"), "bad")
        self.assertEqual(winssh.ident_status(b"SSH-2.0-" + b"a" * 200 + b"\r\n"), "ok")


class Algorithms(unittest.TestCase):
    BAD = (
        b"ssh-dss", b"ssh-rsa", b"3des", b"-cbc", b"hmac-md5", b"sha1",
        b"group14", b"gex-sha1", b"umac", b"gcm", b"chacha20", b"sntrup",
        b"kex-strict", b"ext-info", b"zlib",
    )

    def everything(self):
        return (
            winssh.KEX + winssh.CIPHERS + winssh.MACS + winssh.HOST_KEYS
            + winssh.AUTH + winssh.COMPRESSION
        )

    def test_no_old_or_unimplemented_names(self):
        for name in self.everything():
            for bad in self.BAD:
                self.assertNotIn(bad, name, name)

    def test_openssh_order(self):
        self.assertEqual(winssh.KEX[0], b"curve25519-sha256")
        self.assertEqual(winssh.KEX[-1], b"diffie-hellman-group-exchange-sha256")
        self.assertEqual(winssh.CIPHERS, [b"aes128-ctr", b"aes192-ctr", b"aes256-ctr"])
        self.assertEqual(winssh.MACS, [b"hmac-sha2-256", b"hmac-sha2-512"])
        self.assertEqual(
            winssh.HOST_KEYS,
            [b"rsa-sha2-512", b"rsa-sha2-256", b"ecdsa-sha2-nistp256", b"ssh-ed25519"],
        )

    def test_login_methods_and_no_compression(self):
        self.assertEqual(
            b",".join(winssh.AUTH), b"publickey,password,keyboard-interactive"
        )
        self.assertEqual(winssh.COMPRESSION, [b"none"])


class Keys(unittest.TestCase):
    def blob(self, kind, data=b"\x01" * 8):
        raw = kind.encode()
        return struct.pack(">I", len(raw)) + raw + struct.pack(">I", len(data)) + data

    def test_key_type_is_first_string(self):
        self.assertEqual(winssh.key_type(self.blob("ssh-ed25519")), "ssh-ed25519")

    def test_bad_blob_is_refused(self):
        with self.assertRaises(ValueError):
            winssh.key_type(b"\x00\x00")
        with self.assertRaises(ValueError):
            winssh.key_type(struct.pack(">I", 500) + b"x")

    def test_fingerprint_like_ssh_keygen(self):
        blob = self.blob("ssh-ed25519")
        digest = hashlib.sha256(blob).digest()
        expected = "SHA256:" + base64.b64encode(digest).decode().rstrip("=")
        self.assertEqual(winssh.fingerprint(blob), expected)
        self.assertNotIn("=", winssh.fingerprint(blob))


class Keyboard(unittest.TestCase):
    def test_request_asks_one_password_without_echo(self):
        payload = winssh.info_request()
        self.assertEqual(payload[:4], b"\x00\x00\x00\x00")  # empty name
        self.assertEqual(payload[-1:], b"\x00")  # echo off
        self.assertIn(b"\x00\x00\x00\x0aPassword: \x00", payload)
        self.assertEqual(payload[12:16], b"\x00\x00\x00\x01")  # one question

    def test_answer_is_the_password(self):
        answer = struct.pack(">I", 1) + struct.pack(">I", 6) + b"secret"
        self.assertEqual(winssh.info_answer(answer), b"secret")

    def test_wrong_answers_are_refused(self):
        with self.assertRaises(ValueError):
            winssh.info_answer(struct.pack(">I", 2) + struct.pack(">I", 0) * 2)
        with self.assertRaises(ValueError):
            winssh.info_answer(struct.pack(">I", 1) + struct.pack(">I", 50) + b"ab")
        with self.assertRaises(struct.error):
            winssh.info_answer(b"\x00")


class Limits(unittest.TestCase):
    def test_ten_per_address_then_refused(self):
        limit = winssh.AddressLimit()
        for _ in range(winssh.PER_ADDRESS):
            self.assertTrue(limit.take("192.168.1.50"))
        self.assertFalse(limit.take("192.168.1.50"))
        self.assertTrue(limit.take("192.168.1.51"))

    def test_giving_back_frees_a_slot(self):
        limit = winssh.AddressLimit(limit=1)
        self.assertTrue(limit.take("10.0.0.9"))
        self.assertFalse(limit.take("10.0.0.9"))
        limit.give("10.0.0.9")
        self.assertTrue(limit.take("10.0.0.9"))
        limit.give("10.0.0.9")
        limit.give("10.0.0.9")  # extra give does not go negative
        self.assertEqual(limit.open, {})

    def test_six_tries_and_grace(self):
        self.assertEqual(winssh.MAX_TRIES, 6)
        self.assertEqual(winssh.LOGIN_GRACE, 120)

    def test_text_is_cut(self):
        self.assertEqual(len(winssh.clip("x" * 1000)), winssh.TEXT_LIMIT)
        self.assertEqual(winssh.clip("ciao"), "ciao")


class Delay(unittest.TestCase):
    def test_refusal_waits_between_0_8_and_1_6_seconds(self):
        for _ in range(500):
            wait = winssh.rejection_delay()
            self.assertGreaterEqual(wait, 0.8)
            self.assertLessEqual(wait, 1.6)


class ClientName(unittest.TestCase):
    def test_none_without_the_recognizer(self):
        saved = winssh.strumenti
        winssh.strumenti = None
        try:
            self.assertIsNone(winssh.client_name("SSH-2.0-paramiko_3.0"))
        finally:
            winssh.strumenti = saved

    def test_uses_the_recognizer_and_survives_its_errors(self):
        class Fake:
            @staticmethod
            def ssh_client(text):
                if text == "boom":
                    raise RuntimeError("bug")
                return "Paramiko" if "paramiko" in text else None

        saved = winssh.strumenti
        winssh.strumenti = Fake
        try:
            self.assertEqual(winssh.client_name("SSH-2.0-paramiko_3.0"), "Paramiko")
            self.assertIsNone(winssh.client_name("SSH-2.0-OpenSSH_9.5"))
            self.assertIsNone(winssh.client_name("boom"))
        finally:
            winssh.strumenti = saved


if __name__ == "__main__":
    unittest.main()
