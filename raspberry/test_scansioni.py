import contextlib
import io
import json
import logging
import os
import tempfile
import unittest
from datetime import datetime, timezone

from scansioni import MAX_PORTS, MAX_SOURCES, MIN_PORTS, Log, Scans, event, open_ports, ports_command


def note(port, src="10.0.0.9", proto="TCP"):
    return (f"canary-porta IN=wlan0 OUT= MAC=02:00 SRC={src} DST=10.0.0.1 LEN=60 TOS=0x00 "
            f"TTL=64 ID=1 PROTO={proto} SPT=40000 DPT={port} WINDOW=64240 SYN URGP=0")


def addr(i):
    return f"10.0.{i // 256}.{i % 256}"


class ScansTest(unittest.TestCase):
    def test_a_scan_ends_with_a_pause(self):
        scans = Scans()
        for i, port in enumerate((80, 81, 82, 80)):
            scans.add(note(port), i / 10)
        self.assertEqual(scans.finished(4), [])
        self.assertEqual(scans.finished(6), [("10.0.0.9", [80, 81, 82], 0)])
        self.assertEqual(scans.finished(7), [])

    def test_seconds_are_between_first_and_last_note(self):
        scans = Scans()
        for t, port in ((10, 80), (12.5, 81), (14, 82)):
            scans.add(note(port), t)
        self.assertEqual(scans.finished(20), [("10.0.0.9", [80, 81, 82], 4)])

    def test_a_long_scan_is_told_in_parts(self):
        scans = Scans()
        for second in range(31):
            scans.add(note(1000 + second), second)
        self.assertEqual(len(scans.finished(30)), 1)

    def test_two_ports_are_not_a_scan(self):
        scans = Scans()
        scans.add(note(80), 0)
        scans.add(note(81), 1)
        self.assertEqual(scans.finished(299), [])
        self.assertEqual((scans.finished(300), scans.sources), ([], {}))

    def test_slow_scans_and_ipv6_count(self):
        scans = Scans()
        for i in range(3):
            scans.add(note(80 + i, "fe80::1"), i * 100)
        self.assertEqual(scans.finished(205), [("fe80::1", [80, 81, 82], 200)])

    def test_stop_writes_open_scans_with_three_ports(self):
        scans = Scans()
        for t, port in ((0, 80), (1, 81), (2, 82)):
            scans.add(note(port), t)
        for t, port in ((0, 80), (1, 81)):
            scans.add(note(port, "10.0.0.8"), t)
        self.assertEqual(scans.finished(2.5), [])
        self.assertEqual(scans.finished(2.5, final=True), [("10.0.0.9", [80, 81, 82], 2)])
        self.assertEqual(list(scans.sources), ["10.0.0.8"])

    def test_other_lines_are_ignored(self):
        scans = Scans()
        for line in ("", "usb 1-1: new device", note(53, proto="UDP"), "canary-porta SRC= DPT="):
            scans.add(line, 0)
        self.assertEqual(scans.sources, {})

    def test_full_table_of_scans_ignores_new_source(self):
        scans = Scans()
        for i in range(MAX_SOURCES):
            for port in range(80, 80 + MIN_PORTS):
                scans.add(note(port, addr(i)), 0)
        scans.add(note(80, "192.168.1.200"), 0)
        self.assertEqual(len(scans.sources), MAX_SOURCES)
        self.assertNotIn("192.168.1.200", scans.sources)

    def test_full_table_makes_room_for_a_new_source_from_the_oldest_small_one(self):
        scans = Scans()
        for i in range(MAX_SOURCES):
            scans.add(note(80, addr(i)), i)
        for port in range(80, 80 + MIN_PORTS):
            scans.add(note(port, "192.168.1.200"), 300)
        self.assertEqual(len(scans.sources), MAX_SOURCES)
        self.assertNotIn(addr(0), scans.sources)
        self.assertIn(addr(1), scans.sources)
        self.assertEqual(len(scans.sources["192.168.1.200"][0]), MIN_PORTS)

    def test_ports_per_source_are_bounded(self):
        scans = Scans()
        for port in range(1, MAX_PORTS + 51):
            scans.add(note(port), 0)
        self.assertEqual(len(scans.sources["10.0.0.9"][0]), MAX_PORTS)

    def test_event_has_seconds_and_listed_ports_are_capped(self):
        when = datetime(2027, 1, 1, tzinfo=timezone.utc)
        line = json.loads(event("10.0.0.9", list(range(1, 101)), 42, when))
        self.assertEqual((line["logdata"]["COUNT"], len(line["logdata"]["PORTS"]), line["logdata"]["SECONDS"]), (100, 50, 42))

    def test_ports_of_the_honeypot_ignore_bad_values(self):
        conf = {"ssh.enabled": True, "ssh.port": 22, "http.enabled": False, "http.port": 80,
                "tcpbanner_1.enabled": True, "tcpbanner_1.port": 135, "tcpbanner.enabled": True,
                "a.enabled": True, "a.port": True, "b.enabled": True, "b.port": "23", "c.enabled": True, "c.port": [25]}
        self.assertEqual(open_ports(conf), [22, 135])
        self.assertEqual(open_ports({"a.enabled": True, "a.port": True}), [])
        with self.assertRaises(ValueError):
            open_ports(["not", "an", "object"])

    def test_bad_configuration_is_an_italian_error(self):
        with tempfile.TemporaryDirectory() as d:
            bad, good = os.path.join(d, "bad.conf"), os.path.join(d, "good.conf")
            with open(bad, "w") as f:
                f.write("{non json")
            with open(good, "w") as f:
                json.dump({"ssh.enabled": True, "ssh.port": 22}, f)
            for path in (bad, os.path.join(d, "missing.conf")):
                with self.assertRaises(SystemExit) as cm:
                    ports_command(path)
                self.assertIn("non e' una configurazione valida", str(cm.exception.code))
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                ports_command(good)
            self.assertEqual(out.getvalue(), "22\n")


class LogTest(unittest.TestCase):
    def test_a_failed_write_is_reported_once_and_later_scans_are_kept(self):
        class Full:
            def seek(self, *args):
                raise OSError(28, "No space left on device")

            def write(self, text):
                raise OSError(28, "No space left on device")

        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "scansioni.log")
            h = Log(path)
            real = h.stream
            log = logging.Logger("test")
            log.addHandler(h)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                h.stream = Full()
                log.info("uno")
                log.info("due")
                h.stream = real
                log.info("tre")
                h.stream = Full()
                log.info("quattro")
            h.stream = real
            h.close()
            with open(path) as f:
                saved = f.read()
        self.assertEqual(err.getvalue().count("impossibile scrivere"), 2)
        self.assertIn("tre", saved)
        self.assertNotIn("uno", saved)


if __name__ == "__main__":
    unittest.main()
