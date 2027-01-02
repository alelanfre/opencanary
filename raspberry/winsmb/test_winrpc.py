"""Tests for winrpc.py: the answers on TCP 135 compared with a real Windows capture.

Run: python -m unittest test_winrpc  (no Twisted needed)
"""

import socket
import struct
import unittest
import uuid

import winrpc

# Answers of a real Windows 11 capture, names and addresses already changed.
REF_BIND_EPM = bytes.fromhex("05000c03100000003c00000001000000d016d0160e37000004003133350000000100000000000000045d888aeb1cc9119fe808002b10486002000000")
REF_BIND_3 = bytes.fromhex("05000c03100000006c00000001000000d016d0160f3700000400313335000000030000000200020000000000000000000000000000000000000000000000000033057171babe37498319b5dbef9ccc3601000000030003000000000000000000000000000000000000000000")
REF_BIND_UNKNOWN = bytes.fromhex("05000c03100000003c00000001000000d016d01610370000040031333500000001000000020001000000000000000000000000000000000000000000")
REF_ALIVE2 = bytes.fromhex("0500020310000000d400000002000000bc0000000000000005000700000002005100000051003b0007004400450053004b0054004f0050002d00540045005300540030003000300000000700310030002e00390039002e00310030002e0031003000300000000700310030002e00390039002e00310030002e003100300000000700310030002e00390039002e00310030002e00310030003000000000000900ffff00001e00ffff00001000ffff00000a00ffff00001600ffff00001f00ffff00000e00ffff0000000000000000000000000000")
REF_EPT = bytes.fromhex("050002031000000064020000020000004c0200000000000000000000a5649f7f32119947b7b4e95c9ccb523d04000000040000000000000004000000000000000000000000000000000000000100000000000000140000004e676320506f70204b6579205365727669636500000000000000000000000000000000000200000000000000140000004e676320506f70204b6579205365727669636500000000000000000000000000000000000300000000000000140000004e676320506f70204b6579205365727669636500000000000000000000000000000000000400000000000000140000004e676320506f70204b65792053657276696365004b0000004b000000050013000dae27a2515b82f241b4a91ac9557a101801000200000013000d045d888aeb1cc9119fe808002b10486002000200000001000b020000000100070200c2000100090400c0a80114004a0000004a000000040013000dae27a2515b82f241b4a91ac9557a101801000200000013000d045d888aeb1cc9119fe808002b10486002000200000001000c020000000100100a0073616d7373206c70630000005700000057000000040013000dae27a2515b82f241b4a91ac9557a101801000200000013000d045d888aeb1cc9119fe808002b10486002000200000001000c0200000001001017005369644b6579204c6f63616c20456e6420506f696e7400005200000052000000040013000dae27a2515b82f241b4a91ac9557a101801000200000013000d045d888aeb1cc9119fe808002b10486002000200000001000c02000000010010120070726f7465637465645f73746f7261676500000000000000")
REF_FAULT = bytes.fromhex("0500032310000000200000000200000020000000000000000200011c00000000")

EPM = "e1af8308-5d1f-11c9-91a4-08002b14a0fa"
OXID = "99fcfec4-5260-101b-bbcb-00aa0021347a"
NDR = ("8a885d04-1ceb-11c9-9fe8-08002b104860", 2)
NDR64 = ("71710533-beba-4937-8319-b5dbef9ccc36", 1)
BTFN = ("6cb71c2c-9812-4540-0300-000000000000", 1)
HOST = "192.168.1.20"
LOOKUP_ALL = bytes(36) + struct.pack("<I", 4)  # from the start, 4 entries at most


def syntax_bytes(s):
    return uuid.UUID(s[0]).bytes_le + struct.pack("<I", s[1])


def pdu(ptype, flags, call_id, body):
    return struct.pack("<BBBB4sHHI", 5, 0, ptype, flags, b"\x10\0\0\0", 16 + len(body), 0, call_id) + body


def bind_pdu(iface, ver, syntaxes, call_id=1):
    """One context per syntax, as the probe sent them (context ids 0, 1, ...)."""
    ctx = b""
    for i, s in enumerate(syntaxes):
        ctx += struct.pack("<HBB", i, 1, 0) + uuid.UUID(iface).bytes_le + struct.pack("<I", ver)
        ctx += syntax_bytes(s)
    body = struct.pack("<HHIB3x", 5840, 5840, 0, len(syntaxes)) + ctx
    return pdu(11, 3, call_id, body)


def request_pdu(ctx_id, opnum, stub=b"", call_id=2):
    body = struct.pack("<IHH", len(stub), ctx_id, opnum) + stub
    return pdu(0, 3, call_id, body)


def bound(address=HOST, computer="DESKTOP-TEST000"):
    """A connection where the endpoint mapper (context 0) and ServerAlive2 (context 1) are bound."""
    conv = winrpc.Conversation(computer, address)
    conv.feed(bind_pdu(EPM, 3, [NDR]))
    conv.feed(bind_pdu(OXID, 0, [NDR], call_id=3))
    conv.contexts = {0: ("epm", EPM), 1: ("oxid", OXID)}  # same state as after both binds
    return conv


def without_assoc(answer):
    """Bind answers differ only in the association group, which grows per bind."""
    return answer[:20] + answer[24:]


class BindTests(unittest.TestCase):
    def test_bind_epm_matches_capture(self):
        answer, used = winrpc.Conversation("DESKTOP-TEST000", HOST).feed(bind_pdu(EPM, 3, [NDR]))
        self.assertEqual(used, len(bind_pdu(EPM, 3, [NDR])))
        self.assertEqual(without_assoc(answer), without_assoc(REF_BIND_EPM))

    def test_bind_three_syntaxes_matches_capture(self):
        answer, _ = winrpc.Conversation("DESKTOP-TEST000", HOST).feed(bind_pdu(EPM, 3, [NDR, NDR64, BTFN]))
        self.assertEqual(without_assoc(answer), without_assoc(REF_BIND_3))

    def test_unknown_interface_is_refused_like_windows(self):
        answer, _ = winrpc.Conversation("DESKTOP-TEST000", HOST).feed(
            bind_pdu("12345678-1234-1234-1234-123456789012", 1, [NDR])
        )
        self.assertEqual(without_assoc(answer), without_assoc(REF_BIND_UNKNOWN))

    def test_association_group_grows(self):
        conv = winrpc.Conversation("DESKTOP-TEST000", HOST)
        first, _ = conv.feed(bind_pdu(EPM, 3, [NDR]))
        second, _ = conv.feed(bind_pdu(EPM, 3, [NDR], call_id=2))
        self.assertLess(struct.unpack_from("<I", first, 20)[0], struct.unpack_from("<I", second, 20)[0])

    def test_alter_context_gets_alter_answer(self):
        conv = winrpc.Conversation("DESKTOP-TEST000", HOST)
        conv.feed(bind_pdu(EPM, 3, [NDR]))
        alter = pdu(14, 3, 5, struct.pack("<HHIB3x", 5840, 5840, 0, 1) + struct.pack("<HBB", 7, 1, 0)
                    + uuid.UUID(OXID).bytes_le + struct.pack("<I", 0) + syntax_bytes(NDR))
        answer, _ = conv.feed(alter)
        self.assertEqual(answer[2], 15)
        self.assertEqual(struct.unpack_from("<I", answer, 12)[0], 5)
        self.assertIn(7, conv.contexts)


class RequestTests(unittest.TestCase):
    def test_server_alive2_stub_matches_capture(self):
        stub = winrpc._alive2_stub("DESKTOP-TEST000", ["10.99.10.100", "10.99.10.10", "10.99.10.100"])
        self.assertEqual(stub, REF_ALIVE2[24:])

    def test_server_alive2_gives_only_the_host_address(self):
        answer, _ = bound("10.0.0.5").feed(request_pdu(1, 5))
        self.assertIn("10.0.0.5".encode("utf-16-le"), answer)
        self.assertNotIn(HOST.encode("utf-16-le"), answer)
        self.assertIn("DESKTOP-TEST000".encode("utf-16-le"), answer)
        self.assertNotIn(b"1\x000\x00.\x009\x009\x00", answer)  # no other 10.99.x address

    def test_ept_lookup_matches_capture(self):
        answer, _ = bound().feed(request_pdu(0, 2, LOOKUP_ALL))
        self.assertEqual(answer, REF_EPT)

    def lookup(self, conv, handle, most):
        """One ept_lookup: (handle, entries, status), after checking every length."""
        answer, _ = conv.feed(request_pdu(0, 2, bytes(12) + struct.pack("<I", 0) + handle + struct.pack("<I", most)))
        self.assertEqual(struct.unpack_from("<H", answer, 8)[0], len(answer))
        stub = answer[24:]
        self.assertEqual(struct.unpack_from("<I", answer, 16)[0], len(stub))
        count, room, first, actual = struct.unpack_from("<IIII", stub, 20)
        self.assertEqual((room, first, actual), (most, 0, count))
        return stub[:20], count, struct.unpack_from("<I", stub, len(stub) - 4)[0]

    def test_ept_lookup_respects_the_size_and_ends(self):
        conv, handle, counts = bound(), bytes(20), []
        for _ in range(9):
            handle, count, status = self.lookup(conv, handle, 3)
            counts.append(count)
            if status:
                break
        self.assertEqual(counts, [3, 1, 0])
        self.assertEqual((handle, status), (bytes(20), 0x16C9A0D6))

    def test_ept_lookup_with_a_huge_size_gives_what_there_is(self):
        self.assertEqual(self.lookup(bound(), bytes(20), 500)[1:], (4, 0))

    def test_ept_lookup_cut_short_closes(self):
        with self.assertRaises(ValueError):
            bound().feed(request_pdu(0, 2, bytes(8)))

    def test_alive2_lengths_agree_for_any_name(self):
        for name in ("PC", "ABC", "DESKTOP-TEST000"):
            stub = winrpc._alive2_stub(name, [HOST])
            room, total, security = struct.unpack_from("<IHH", stub, 8)
            self.assertEqual(room, total)
            self.assertEqual(stub[16 + 2 * security :][:4], bytes.fromhex("0900ffff"))
            self.assertEqual(len(stub) % 4, 0)
            self.assertIn(len(stub) - 16 - 2 * total, (8, 10))  # padding, reserved, status

    def test_ept_lookup_uses_our_address(self):
        answer, _ = bound("10.0.0.5").feed(request_pdu(0, 2, LOOKUP_ALL))
        self.assertIn(socket.inet_aton("10.0.0.5"), answer)
        self.assertNotIn(socket.inet_aton(HOST), answer)

    def test_ept_map_says_not_registered(self):
        answer, _ = bound().feed(request_pdu(0, 3, bytes(40) + struct.pack("<I", 4)))
        # handle, count, array (size, first, count), status
        self.assertEqual(answer[24:], bytes(20) + struct.pack("<5I", 0, 4, 0, 0, 0x16C9A0D6))

    def test_unknown_opnum_gives_fault_like_windows(self):
        answer, _ = bound().feed(request_pdu(0, 99))
        self.assertEqual(answer, REF_FAULT)

    def test_request_on_unbound_context_closes(self):
        with self.assertRaises(ValueError):
            winrpc.Conversation("DESKTOP-TEST000", HOST).feed(request_pdu(0, 2))


class StreamTests(unittest.TestCase):
    def test_non_rpc_bytes_get_silence_and_mark_foreign(self):
        conv = winrpc.Conversation("DESKTOP-TEST000", HOST)
        data = b"GET / HTTP/1.0\r\n\r\n"
        answer, used = conv.feed(data)
        self.assertEqual((answer, used), (b"", len(data)))
        self.assertTrue(conv.foreign)
        self.assertEqual(conv.action, "estraneo")

    def test_half_a_pdu_waits_for_the_rest(self):
        conv = winrpc.Conversation("DESKTOP-TEST000", HOST)
        data = bind_pdu(EPM, 3, [NDR])
        self.assertEqual(conv.feed(data[:10]), (b"", 0))
        self.assertEqual(conv.feed(data[:-1]), (b"", 0))
        answer, used = conv.feed(data)
        self.assertEqual(used, len(data))
        self.assertTrue(answer)

    def test_two_requests_in_one_connection(self):
        conv = bound()
        data = request_pdu(1, 5, call_id=4) + request_pdu(0, 2, LOOKUP_ALL, call_id=5)
        first, used = conv.feed(data)
        second, used2 = conv.feed(data[used:])
        self.assertEqual(used + used2, len(data))
        self.assertEqual(struct.unpack_from("<I", first, 12)[0], 4)
        self.assertEqual(struct.unpack_from("<I", second, 12)[0], 5)

    def test_frame_too_big_is_refused(self):
        with self.assertRaises(ValueError):
            winrpc.Conversation("DESKTOP-TEST000", HOST).feed(
                struct.pack("<BBBB4sHHI", 5, 0, 0, 3, b"\x10\0\0\0", winrpc.MAX_FRAG + 1, 0, 1)
            )

    def test_too_many_requests_is_refused(self):
        conv = bound()
        for _ in range(winrpc.MAX_REQUESTS - 2):
            conv.feed(request_pdu(0, 99))
        with self.assertRaises(ValueError):
            conv.feed(request_pdu(0, 99))

    def test_too_many_contexts_is_refused(self):
        with self.assertRaises(ValueError):
            winrpc.Conversation("DESKTOP-TEST000", HOST).feed(bind_pdu(EPM, 3, [NDR] * 9))

    def test_truncated_bind_is_refused(self):
        data = bind_pdu(EPM, 3, [NDR])
        broken = data[:16] + data[16:30]
        broken = struct.pack("<BBBB4sHHI", 5, 0, 11, 3, b"\x10\0\0\0", len(broken), 0, 1) + broken[16:]
        with self.assertRaises(ValueError):
            winrpc.Conversation("DESKTOP-TEST000", HOST).feed(broken)


class ActionTests(unittest.TestCase):
    def test_action_keeps_the_most_significant(self):
        conv = winrpc.Conversation("DESKTOP-TEST000", HOST)
        conv.feed(bind_pdu(EPM, 3, [NDR]))
        self.assertEqual(conv.action, "bind")
        conv.contexts = {0: ("epm", EPM), 1: ("oxid", OXID)}
        conv.feed(request_pdu(1, 5))
        self.assertEqual(conv.action, "nome")
        conv.feed(request_pdu(0, 2, LOOKUP_ALL))
        self.assertEqual(conv.action, "elenco")
        conv.feed(request_pdu(0, 99))
        self.assertEqual(conv.action, "elenco")

    def test_interface_is_the_last_one_asked(self):
        conv = bound()
        conv.feed(request_pdu(1, 5))
        self.assertEqual(conv.interface, OXID)

    def test_answers_do_not_name_the_software(self):
        answer, _ = bound().feed(request_pdu(1, 5))
        for word in (b"OpenCanary", b"Twisted", b"Linux", b"Debian", b"Python"):
            self.assertNotIn(word, answer)


if __name__ == "__main__":
    unittest.main()
