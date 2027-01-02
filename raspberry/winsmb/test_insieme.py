"""Tests for the whole honeypot: every module says the same PC name and Windows 11
version, and none of them gives itself away. Also tests for ../confronta.py.

Pure logic only: runs on the PC without Twisted. Modules that are not here yet are skipped.
"""

import re
import socket
import struct
import sys
import threading
import time
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))  # confronta.py lives one folder up

import confronta  # noqa: E402
import winnames  # noqa: E402
import winnbt  # noqa: E402
import winrpc  # noqa: E402
import winsmb  # noqa: E402
from test_winsmb import HELLO, negotiate, setup  # noqa: E402

NAME = "DESKTOP-TEST000"
ADDRESS = "192.168.1.10"
PEER = "192.168.1.20"
FORBIDDEN = ("opencanary", "twisted", "linux", "debian", "python")

NAME_LINE = 'socket.gethostname().split(".")[0].upper()[:15]'


def utf16(text):
    return text.encode("utf-16-le")


def rpc_answers():
    conversation = winrpc.Conversation(NAME, ADDRESS)
    bind_pdu = confronta.bind(confronta.OXID, 0, 0)
    first, used = conversation.feed(bind_pdu)
    request_pdu = confronta.request(5, b"")
    second, _ = conversation.feed(request_pdu)
    return [first, second]


def nbstat_query():
    # "*" asks for all names: NetBIOS encoding of 0x2A and 0x00 padding.
    wildcard = b"\x20" + b"CK" + b"AA" * 15 + b"\x00"
    return struct.pack(">HHHHHH", 0x1234, 0, 1, 0, 0, 0) + wildcard + struct.pack(">HH", 0x21, 1)


def nbns_answers():
    answer = winnames.nbns_answer(nbstat_query(), PEER, NAME, lambda peer: ADDRESS)
    return [answer.reply] if answer else []


def nbt_answers():
    """The port 139 session, then NTLM: the challenge carries the name and the version."""
    session = winnbt.Session(NAME, lambda data: None)
    out = [session.feed(confronta.session(NAME))]
    out.append(session.feed(winnbt.frame(0x00, negotiate(0x311))))
    out.append(session.feed(winnbt.frame(0x00, setup(HELLO))))
    return out


def smb_answers():
    smb = winsmb.Session(NAME, lambda data: None)
    return [smb.reply(negotiate(0x311)), smb.reply(setup(HELLO))]


def challenge_of(chunks):
    """The NTLM challenge inside the answers of one SMB session, or b''."""
    for chunk in chunks:
        index = chunk.find(winsmb.NTLM + struct.pack("<I", 2))
        if index >= 0:
            return chunk[index:]
    return b""


class ModulesTest(unittest.TestCase):
    def test_every_module_uses_the_same_name_rule(self):
        # winssh sends no PC name (its banner is OpenSSH_for_Windows_9.5): not in this list.
        for module in ("winrpc", "winnames", "winnbt", "winsmb", "winrdp"):
            path = HERE / f"{module}_module.py"
            if not path.exists():
                continue  # not written yet: checked when it is
            with self.subTest(module=module):
                self.assertIn(NAME_LINE, path.read_text(encoding="utf-8"))

    def test_the_name_is_the_same_everywhere(self):
        rpc = b"".join(rpc_answers())
        self.assertIn(utf16(NAME), rpc)
        nbstat = b"".join(nbns_answers())
        self.assertIn(NAME.ljust(15).encode(), nbstat)
        for chunks in (nbt_answers(), smb_answers()):
            challenge = challenge_of(chunks)
            self.assertTrue(challenge, "no NTLM challenge in the answers")
            self.assertIn(utf16(NAME), challenge)

    def test_windows_version_is_the_same_everywhere(self):
        version = winsmb.WINDOWS_VERSION  # Windows 11 build 26100
        self.assertEqual(struct.unpack_from("<H", version, 2)[0], 26100)
        for chunks in (nbt_answers(), smb_answers()):
            self.assertIn(version, challenge_of(chunks))

    def test_no_module_names_the_system_it_runs_on(self):
        answers = rpc_answers() + nbns_answers() + nbt_answers() + smb_answers()
        for word in FORBIDDEN:
            for data in answers:
                lowered = bytes(data).lower()
                self.assertNotIn(word.encode(), lowered, word)
                self.assertNotIn(utf16(word).lower(), lowered, word)


class ConfrontaTest(unittest.TestCase):
    """confronta.py against a tiny fake server on this PC (no real honeypot needed)."""

    def setUp(self):
        self.old = confronta.TIMEOUT
        confronta.TIMEOUT = 0.5
        self.addCleanup(setattr, confronta, "TIMEOUT", self.old)

    def server(self, reply, *, close=False, silent=False):
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(5)
        self.addCleanup(listener.close)

        def serve():
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            with conn:
                if silent:
                    time.sleep(1.0)
                    return
                conn.recv(4096)
                if reply is not None:
                    conn.sendall(reply)
                if close:
                    return
                time.sleep(0.5)

        threading.Thread(target=serve, daemon=True).start()
        return listener.getsockname()[1]

    def test_reference_is_clean(self):
        """Only placeholder names and addresses are left in the reference capture."""
        allowed = {"DESKTOP-TEST000", "10.99.10.100", "10.99.10.10"}
        raw = bytes.fromhex(confronta.REFERENCE["ServerAlive2"][1])
        for text in re.findall(rb"(?:[\x20-\x7e]\x00){4,}", raw):
            self.assertIn(text.decode("utf-16-le"), allowed)

    def test_reference_name_is_read(self):
        self.assertEqual(confronta.name_from(confronta.reference("ServerAlive2")[1]), NAME)

    def test_same_answer_is_uguale(self):
        port = self.server(confronta.reference("bind epm")[0])
        got = confronta.exchange("127.0.0.1", port, [confronta.bind(confronta.EPM, 3, 0)])
        self.assertEqual(confronta.compare("bind epm", got, confronta.reference("bind epm")), "uguale")

    def test_name_length_does_not_make_server_alive2_differ(self):
        ref = confronta.reference("ServerAlive2")
        shorter = ref[1][:-6]  # a shorter PC name: the answer is shorter, the RPC header is the same
        self.assertEqual(confronta.compare("ServerAlive2", [ref[0], shorter], ref), "uguale")
        self.assertEqual(confronta.compare("bind epm", [shorter], confronta.reference("bind epm")), "diverso")

    def test_different_header_is_diverso(self):
        wrong = bytearray(confronta.reference("bind epm")[0])
        wrong[2] = 0x0B  # a request, not an answer
        port = self.server(bytes(wrong))
        got = confronta.exchange("127.0.0.1", port, [confronta.bind(confronta.EPM, 3, 0)])
        self.assertEqual(confronta.compare("bind epm", got, confronta.reference("bind epm")), "diverso")

    def test_no_answer_is_silenzio(self):
        port = self.server(None, silent=True)
        self.assertEqual(confronta.exchange("127.0.0.1", port, []), ["silenzio"])

    def test_closed_connection_is_chiuso(self):
        port = self.server(None, close=True)
        self.assertEqual(confronta.exchange("127.0.0.1", port, [b"junk"]), ["chiuso"])

    def test_port_with_nobody_is_non_risponde(self):
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        got = confronta.exchange("127.0.0.1", port, [b"x"])
        self.assertEqual(confronta.compare("x", got, ["silenzio"]), "non risponde")

    def test_silent_closed_port_is_tace(self):
        def timeout(*args):
            raise socket.timeout("timed out")

        self.assertEqual(confronta.silent("127.0.0.1", 21000, timeout), "tace")

    def test_refused_port_is_rifiuta(self):
        def refused(*args):
            raise ConnectionRefusedError()

        self.assertEqual(confronta.silent("127.0.0.1", 21000, refused), "rifiuta")

    def test_open_port_is_reported(self):
        class Fine:
            def close(self):
                pass

        self.assertEqual(confronta.silent("127.0.0.1", 21000, lambda *a: Fine()), "aperta")

    def test_closed_check_passes_only_if_all_are_silent(self):
        port = self.server(confronta.reference("bind epm")[0])

        def timeout(*args):
            raise socket.timeout("timed out")

        def refused(*args):
            raise ConnectionRefusedError()

        with redirect_stdout(StringIO()):
            self.assertEqual(confronta.check_closed("127.0.0.1", {135: port}, timeout), 0)
            self.assertEqual(confronta.check_closed("127.0.0.1", {135: port}, refused), 1)

    def test_closed_check_needs_port_135_open(self):
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        with redirect_stdout(StringIO()):
            self.assertEqual(confronta.check_closed("127.0.0.1", {135: port}, lambda *a: None), 1)

    def test_ports_option(self):
        self.assertEqual(confronta.parse_ports("135=21135,139=21139"), {135: 21135, 139: 21139})
        self.assertEqual(confronta.parse_ports(""), {})


if __name__ == "__main__":
    unittest.main()
