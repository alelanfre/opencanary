import random
import socket
import struct
import unittest

import winnames

COMPUTER = "DESKTOP-TEST000"
US = "192.168.1.10"
PEER = "192.168.1.20"


def ip_for(peer):
    return US


def nb_name(raw):
    """Encode 16 raw name bytes the way NetBIOS puts them on the wire."""
    return bytes([0x20]) + b"".join(
        bytes([0x41 + (b >> 4), 0x41 + (b & 15)]) for b in raw
    ) + b"\0"


def name16(text, suffix):
    return text.encode().ljust(15) + bytes([suffix])


def nb_query(raw, qtype=0x20, qclass=1, flags=0, txid=0x1234, questions=1):
    return (
        struct.pack(">HHHHHH", txid, flags, questions, 0, 0, 0)
        + nb_name(raw)
        + struct.pack(">HH", qtype, qclass)
    )


def labels_query(labels, qtype=1, qclass=1, flags=0, txid=0x4321, questions=1):
    body = b"".join(bytes([len(x)]) + x for x in labels) + b"\0"
    return (
        struct.pack(">HHHHHH", txid, flags, questions, 0, 0, 0)
        + body
        + struct.pack(">HH", qtype, qclass)
    )


def names_in(reply):
    """The 3 NBSTAT name entries of a wildcard answer."""
    start = 12 + 34 + 10 + 1
    return [reply[start + 18 * i : start + 18 * i + 18] for i in range(3)]


class NetBIOSTest(unittest.TestCase):
    def answer(self, data, peer=PEER):
        return winnames.nbns_answer(data, peer, COMPUTER, ip_for)

    def test_own_name_answered_with_our_address(self):
        got = self.answer(nb_query(name16(COMPUTER, 0x00)))
        self.assertIsNotNone(got)
        reply = got.reply
        self.assertEqual(struct.unpack(">HHHHHH", reply[:12]), (0x1234, 0x8500, 0, 1, 0, 0))
        self.assertEqual(reply[-4:], socket.inet_aton(US))
        self.assertEqual((got.protocol, got.kind, got.query), ("NetBIOS", "nome", COMPUTER))

    def test_workstation_and_server_suffix_answered(self):
        self.assertIsNotNone(self.answer(nb_query(name16(COMPUTER, 0x20))))

    def test_lowercase_query_answered(self):
        self.assertIsNotNone(self.answer(nb_query(name16(COMPUTER.lower(), 0x00))))

    def test_other_names_and_suffixes_silent(self):
        for raw in (
            name16(COMPUTER, 0x1E),  # browser
            name16("DESKTOP-OTHER", 0x00),
            name16("WPAD", 0x00),
            name16("ISATAP", 0x00),
            name16("WORKGROUP", 0x00),
        ):
            self.assertIsNone(self.answer(nb_query(raw)), raw)

    def test_wildcard_with_name_type_silent(self):
        self.assertIsNone(self.answer(nb_query(winnames.WILDCARD, qtype=0x20)))

    def test_nbstat_wildcard_lists_names_and_zero_mac(self):
        got = self.answer(nb_query(winnames.WILDCARD, qtype=0x21))
        self.assertIsNotNone(got)
        reply = got.reply
        self.assertEqual(struct.unpack_from(">H", reply, 2)[0], 0x8400)
        self.assertEqual(reply[12 + 34 + 10], 3)
        entries = names_in(reply)
        self.assertEqual(entries[0], name16(COMPUTER, 0x00) + b"\x04\x00")
        self.assertEqual(entries[1], name16(COMPUTER, 0x20) + b"\x04\x00")
        self.assertEqual(entries[2], name16("WORKGROUP", 0x00) + b"\x84\x00")
        self.assertEqual(reply[-46:], bytes(46))
        self.assertEqual(got.kind, "stato")
        self.assertEqual(got.query, "*")

    def test_status_carries_the_network_card_when_known(self):
        card = bytes.fromhex("020000aabbcc")
        got = winnames.nbns_answer(
            nb_query(winnames.WILDCARD, qtype=0x21), PEER, COMPUTER, ip_for, card)
        self.assertEqual(got.reply[-46:], card + bytes(40))

    def test_card_address_unknown_is_zero(self):
        self.assertEqual(winnames.card_address("/does/not/exist"), bytes(6))

    def test_nbstat_own_name_answered(self):
        got = self.answer(nb_query(name16(COMPUTER, 0x00), qtype=0x21))
        self.assertIsNotNone(got)
        self.assertEqual(got.query, COMPUTER)

    def test_only_local_private_peers(self):
        raw = name16(COMPUTER, 0x00)
        for peer in ("10.1.2.3", "172.16.5.5", "192.168.9.9", "169.254.1.1", "127.0.0.1"):
            self.assertIsNotNone(self.answer(nb_query(raw), peer), peer)
        for peer in ("8.8.8.8", "172.32.0.1", "203.0.113.7"):
            self.assertIsNone(self.answer(nb_query(raw), peer), peer)

    def test_no_address_means_silence(self):
        got = winnames.nbns_answer(
            nb_query(name16(COMPUTER, 0x00)), PEER, COMPUTER, lambda peer: None
        )
        self.assertIsNone(got)

    def test_replies_are_small(self):
        for qtype in (0x20, 0x21):
            got = self.answer(nb_query(winnames.WILDCARD if qtype == 0x21 else name16(COMPUTER, 0), qtype=qtype))
            self.assertLess(len(got.reply), 300)

    def test_malformed_and_not_queries_silent(self):
        good = nb_query(name16(COMPUTER, 0x00))
        cases = {
            "response bit": nb_query(name16(COMPUTER, 0), flags=0x8000),
            "opcode 1": nb_query(name16(COMPUTER, 0), flags=0x0800),
            "two questions": nb_query(name16(COMPUTER, 0), questions=2),
            "class 2": nb_query(name16(COMPUTER, 0), qclass=2),
            "short": good[:49],
            "long": good + bytes(600),
            "compressed": good[:12] + b"\xc0\x0c" + good[14:],
            "bad character": good[:13] + b"Z" + good[14:],
            "no terminator": good[:45] + b"\x01" + good[46:],
        }
        for name, data in cases.items():
            self.assertIsNone(self.answer(data), name)


class LLMNRTest(unittest.TestCase):
    def answer(self, data, peer=PEER):
        return winnames.llmnr_answer(data, peer, COMPUTER, ip_for)

    def test_a_record_for_own_name(self):
        got = self.answer(labels_query([COMPUTER.encode()]))
        self.assertIsNotNone(got)
        self.assertEqual(struct.unpack_from(">H", got.reply, 2)[0], 0x8000)
        self.assertEqual(struct.unpack_from(">H", got.reply, 6)[0], 1)
        self.assertEqual(got.reply[-4:], socket.inet_aton(US))
        self.assertEqual((got.protocol, got.kind), ("LLMNR", "indirizzo"))

    def test_any_gives_the_a_record(self):
        got = self.answer(labels_query([COMPUTER.encode()], qtype=255))
        self.assertEqual(got.reply[-4:], socket.inet_aton(US))

    def test_aaaa_gets_empty_answer(self):
        got = self.answer(labels_query([COMPUTER.encode()], qtype=28))
        self.assertIsNotNone(got)
        self.assertEqual(struct.unpack_from(">H", got.reply, 6)[0], 0)
        self.assertEqual(len(got.reply), len(labels_query([COMPUTER.encode()], qtype=28)))

    def test_name_case_ignored(self):
        self.assertIsNotNone(self.answer(labels_query([b"desktop-test000"])))

    def test_other_names_and_types_silent(self):
        for labels, qtype in (
            ([b"WPAD"], 1),
            ([b"ISATAP"], 1),
            ([b"DESKTOP-OTHER"], 1),
            ([COMPUTER.encode()], 15),  # MX
            ([COMPUTER.encode(), b"local"], 1),
        ):
            self.assertIsNone(self.answer(labels_query(labels, qtype=qtype)), labels)

    def test_only_local_peers(self):
        self.assertIsNone(self.answer(labels_query([COMPUTER.encode()]), "8.8.8.8"))

    def test_malformed_silent(self):
        good = labels_query([COMPUTER.encode()])
        cases = {
            "response bit": labels_query([COMPUTER.encode()], flags=0x8000),
            "two questions": labels_query([COMPUTER.encode()], questions=2),
            "class 2": labels_query([COMPUTER.encode()], qclass=2),
            "compressed": good[:12] + b"\xc0\x0c" + good[14:],
            "short": good[:17],
            "cut label": good[:12] + b"\x0f" + b"DESK",
            "no end": good[:-4],
        }
        for name, data in cases.items():
            self.assertIsNone(self.answer(data), name)


class FuzzTest(unittest.TestCase):
    def test_random_input_never_raises(self):
        rnd = random.Random(7)
        seeds = [
            nb_query(name16(COMPUTER, 0)),
            nb_query(winnames.WILDCARD, qtype=0x21),
            labels_query([COMPUTER.encode()]),
        ]
        for _ in range(3000):
            if rnd.random() < 0.5:
                data = bytes(rnd.randrange(256) for _ in range(rnd.randrange(600)))
            else:
                data = bytearray(rnd.choice(seeds))
                for _ in range(rnd.randrange(1, 6)):
                    data[rnd.randrange(len(data))] = rnd.randrange(256)
                data = bytes(data)
            for answer in (
                winnames.nbns_answer(data, PEER, COMPUTER, ip_for),
                winnames.llmnr_answer(data, PEER, COMPUTER, ip_for),
            ):
                self.assertTrue(answer is None or isinstance(answer, winnames.Answer))


class ThrottleTest(unittest.TestCase):
    def test_one_per_window_and_memory_cap(self):
        clock = [0.0]
        throttle = winnames.Throttle(lambda: clock[0])
        key = (PEER, "NetBIOS", "nome")
        self.assertTrue(throttle.allow(key))
        clock[0] = 599
        self.assertFalse(throttle.allow(key))
        clock[0] = 600
        self.assertTrue(throttle.allow(key))
        for i in range(400):
            throttle.allow(("10.0.0.%d" % (i % 250), "LLMNR", str(i)))
        self.assertLessEqual(len(throttle.seen), 256)


class OwnAddressTest(unittest.TestCase):
    def test_loopback_route(self):
        self.assertEqual(winnames.own_address("127.0.0.1"), "127.0.0.1")

    def test_never_raises(self):
        self.assertIn(type(winnames.own_address("192.168.1.20")), (str, type(None)))


if __name__ == "__main__":
    unittest.main()
