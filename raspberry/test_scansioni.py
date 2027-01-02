import contextlib
import io
import json
import logging
import os
import shutil
import subprocess
import tempfile
import unittest
from datetime import datetime, timezone

from scansioni import MAX_PORTS, MAX_SOURCES, MIN_PORTS, Log, Scans, event, open_ports, ports_command, write


def note(port, src="10.0.0.9", proto="TCP", word="porta"):
    return (f"canary-{word} IN=wlan0 OUT= MAC=02:00 SRC={src} DST=10.0.0.1 LEN=60 TOS=0x00 "
            f"TTL=64 ID=1 PROTO={proto} SPT=40000 DPT={port} WINDOW=64240 SYN URGP=0")


def hidden(port, src="10.0.0.9"):
    return note(port, src, word="muta")


def udp(port, src="10.0.0.9"):
    return note(port, src, proto="UDP", word="udp")


def addr(i):
    return f"10.0.{i // 256}.{i % 256}"


class ScansTest(unittest.TestCase):
    def test_a_scan_ends_with_a_pause(self):
        scans = Scans()
        for i, port in enumerate((80, 81, 82, 80)):
            scans.add(note(port), i / 10)
        self.assertEqual(scans.finished(4), [])
        self.assertEqual(scans.finished(6), [("normale", "10.0.0.9", [80, 81, 82], 0)])
        self.assertEqual(scans.finished(7), [])

    def test_seconds_are_between_first_and_last_note(self):
        scans = Scans()
        for t, port in ((10, 80), (12.5, 81), (14, 82)):
            scans.add(note(port), t)
        self.assertEqual(scans.finished(20), [("normale", "10.0.0.9", [80, 81, 82], 4)])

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
        self.assertEqual(scans.finished(205), [("normale", "fe80::1", [80, 81, 82], 200)])

    def test_stop_writes_open_scans_with_three_ports(self):
        scans = Scans()
        for t, port in ((0, 80), (1, 81), (2, 82)):
            scans.add(note(port), t)
        for t, port in ((0, 80), (1, 81)):
            scans.add(note(port, "10.0.0.8"), t)
        self.assertEqual(scans.finished(2.5), [])
        self.assertEqual(scans.finished(2.5, final=True), [("normale", "10.0.0.9", [80, 81, 82], 2)])
        self.assertEqual(list(scans.sources), [("normale", "10.0.0.8")])

    def test_other_lines_are_ignored(self):
        scans = Scans()
        for line in ("", "usb 1-1: new device", note(53, proto="UDP"), "canary-porta SRC= DPT=",
                     note(80, word="udp"), note(81, proto="UDP", word="muta")):
            scans.add(line, 0)
        self.assertEqual(scans.sources, {})

    def test_full_table_of_scans_ignores_new_source(self):
        scans = Scans()
        for i in range(MAX_SOURCES):
            for port in range(80, 80 + MIN_PORTS["normale"]):
                scans.add(note(port, addr(i)), 0)
        scans.add(note(80, "192.168.1.200"), 0)
        self.assertEqual(len(scans.sources), MAX_SOURCES)
        self.assertNotIn(("normale", "192.168.1.200"), scans.sources)

    def test_full_table_makes_room_for_a_new_source_from_the_oldest_small_one(self):
        scans = Scans()
        for i in range(MAX_SOURCES):
            scans.add(note(80, addr(i)), i)
        for port in range(80, 80 + MIN_PORTS["normale"]):
            scans.add(note(port, "192.168.1.200"), 300)
        self.assertEqual(len(scans.sources), MAX_SOURCES)
        self.assertNotIn(("normale", addr(0)), scans.sources)
        self.assertIn(("normale", addr(1)), scans.sources)
        self.assertEqual(len(scans.sources[("normale", "192.168.1.200")][0]), MIN_PORTS["normale"])

    def test_ports_per_source_are_bounded(self):
        scans = Scans()
        for port in range(1, MAX_PORTS + 51):
            scans.add(note(port), 0)
        self.assertEqual(len(scans.sources[("normale", "10.0.0.9")][0]), MAX_PORTS)

    def test_event_has_seconds_and_listed_ports_are_capped(self):
        when = datetime(2027, 1, 1, tzinfo=timezone.utc)
        line = json.loads(event("normale", "10.0.0.9", list(range(1, 101)), 42, when))
        self.assertEqual((line["logdata"]["COUNT"], len(line["logdata"]["PORTS"]), line["logdata"]["SECONDS"]), (100, 50, 42))

    def test_normal_scan_event_has_no_kind_as_before(self):
        when = datetime(2027, 1, 1, tzinfo=timezone.utc)
        self.assertNotIn("KIND", json.loads(event("normale", "10.0.0.9", [80, 81, 82], 0, when))["logdata"])
        self.assertEqual(json.loads(event("nascosta", "10.0.0.9", [80, 81, 82], 0, when))["logdata"]["KIND"], "nascosta")

    def test_hidden_scan_is_its_own_event(self):
        scans = Scans()
        for t, port in ((0, 22), (1, 135), (2, 445)):
            scans.add(hidden(port), t)
        self.assertEqual(scans.finished(10), [("nascosta", "10.0.0.9", [22, 135, 445], 2)])

    def test_same_address_normal_and_hidden_gives_two_events(self):
        scans = Scans()
        for t, port in ((0, 22), (1, 135), (2, 445)):
            scans.add(note(port), t)
            scans.add(hidden(port + 1), t)
        ready = scans.finished(10)
        self.assertEqual(sorted(kind for kind, *_ in ready), ["nascosta", "normale"])

    def test_udp_needs_ten_ports(self):
        scans = Scans()
        for port in range(2000, 2009):
            scans.add(udp(port), 0)
        self.assertEqual(scans.finished(10), [])
        scans.add(udp(2009), 0)
        self.assertEqual(scans.finished(10), [("udp", "10.0.0.9", list(range(2000, 2010)), 0)])

    def test_udp_home_noise_is_not_counted(self):
        scans = Scans()
        for port in (137, 1900, 5353, 5355, 67, 68, 123, 138, 2000, 2001):
            scans.add(udp(port), 0)
        self.assertEqual(scans.sources[("udp", "10.0.0.9")][0], {2000, 2001})
        self.assertEqual(scans.finished(10), [])

    def test_hidden_and_udp_counts_are_not_mixed_with_normal_ones(self):
        scans = Scans()
        for port in range(2000, 2008):
            scans.add(udp(port), 0)
        for port in (80, 81, 82):
            scans.add(note(port), 0)
        self.assertEqual(scans.finished(10), [("normale", "10.0.0.9", [80, 81, 82], 0)])
        self.assertEqual(len(scans.sources), 1)

    def test_memory_limit_holds_across_kinds(self):
        scans = Scans()
        for i in range(MAX_SOURCES):
            scans.add(hidden(80, addr(i)), i)
        for port in range(80, 80 + MIN_PORTS["normale"]):
            scans.add(note(port, addr(9999)), 300)
        self.assertEqual(len(scans.sources), MAX_SOURCES)
        self.assertNotIn(("nascosta", addr(0)), scans.sources)
        self.assertIn(("normale", addr(9999)), scans.sources)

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


class IgnoreTest(unittest.TestCase):
    def written(self, listed):
        ready = [("normale", a, [1, 2, 3], 0) for a in ("10.0.0.9", "10.0.1.7", "fe80::1")]
        log, lines = logging.Logger("test"), []
        handler = logging.Handler()
        handler.emit = lambda record: lines.append(json.loads(record.getMessage())["src_host"])
        log.addHandler(handler)
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "c.conf")
            with open(path, "w") as f:
                f.write(listed)
            write(log, ready, path)
        return lines

    def test_ignored_addresses_and_networks_are_not_written(self):
        self.assertEqual(self.written('{"ip.ignorelist": ["10.0.0.9"]}'), ["10.0.1.7", "fe80::1"])
        self.assertEqual(self.written('{"ip.ignorelist": ["10.0.0.5/16"]}'), ["fe80::1"])

    def test_a_bad_list_loses_no_scan(self):
        for text in ('{}', '[]', 'x', '{"ip.ignorelist": ["boh", null, 5]}', '{"ip.ignorelist": "10.0.0.9"}'):
            with self.subTest(text):
                self.assertEqual(len(self.written(text)), 3)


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


HERE =os.path.dirname(os.path.abspath(__file__))
GIT_BASH = "C:/Program Files/Git/bin/bash.exe"


def find_bash():
    # On Windows a plain "bash" may be WSL, which cannot see the fake commands
    if os.name == "nt":
        return GIT_BASH if os.path.exists(GIT_BASH) else None
    return shutil.which("bash")


def posix(path):
    p = path.replace("\\", "/")
    if os.name == "nt" and p[1:3] == ":/":
        p = "/" + p[0].lower() + p[2:]
    return p


def rules_of(ports_body):
    """Runs scansioni.sh --mostra with a fake python3 that prints ports_body. Returns (code, stdout)."""
    folder = tempfile.mkdtemp()
    try:
        path = os.path.join(folder, "python3")
        with open(path, "w", newline="\n") as f:
            f.write("#!/bin/sh\n" + ports_body)
        os.chmod(path, 0o755)
        result = subprocess.run(
            [find_bash(), "-c", 'PATH="$1:$PATH"; shift; exec bash "$@"', "bash", posix(folder),
             posix(os.path.join(HERE, "scansioni.sh")), "--mostra"],
            capture_output=True, text=True, timeout=60)
    finally:
        shutil.rmtree(folder, ignore_errors=True)
    return result.returncode, result.stdout


@unittest.skipIf(find_bash() is None, "bash non disponibile")
class ScansioniRulesTest(unittest.TestCase):
    def rules(self):
        code, out = rules_of('echo "22, 135, 7680"\n')
        self.assertEqual(code, 0)
        return out.splitlines()

    def order(self, lines, *needles):
        """Index of each needle, which must appear exactly once and in this order."""
        found = []
        for needle in needles:
            hits = [i for i, line in enumerate(lines) if needle in line]
            self.assertEqual(len(hits), 1, f"{needle!r} must appear once, found {len(hits)}")
            found.append(hits[0])
        self.assertEqual(found, sorted(found), "rules out of order")

    def test_order_of_the_rules(self):
        lines = self.rules()
        self.order(lines,
                   'iifname != "wlan0" accept',
                   "ct state established,related accept",
                   'jump nota_udp',
                   "meta l4proto != tcp accept",
                   "== 0 jump nota_muta",
                   "== fin jump nota_muta",
                   "== fin | psh | urg",
                   "== ack jump nota_muta",
                   "tcp flags & (fin | syn | rst | ack) != syn accept",
                   "tcp dport { 22, 135, 7680, 49670 } accept",
                   'jump nota_porta')

    def test_hidden_scans_and_udp_have_their_own_prefix_and_limit(self):
        lines = self.rules()
        for kind in ("porta", "muta", "udp"):
            start = next(i for i, line in enumerate(lines) if f"chain nota_{kind} " in line)
            self.assertIn("update @visti4 { ip saddr limit rate over", lines[start + 1])
            self.assertIn("update @visti6 { ip6 saddr limit rate over", lines[start + 2])
            self.assertIn(f'limit rate 300/minute burst 300 packets log prefix "canary-{kind} "', lines[start + 3])
        udp = [line for line in lines if 'jump nota_udp' in line]
        self.assertEqual(len(udp), 1)
        self.assertIn("meta pkttype host", udp[0])
        for port in ("67", "68", "123", "137", "138", "1900", "5353", "5355"):
            self.assertIn(port, udp[0])

    def test_no_reset_and_no_drop_in_the_notes(self):
        text = "\n".join(self.rules())
        self.assertNotIn("reject", text)
        self.assertNotIn(" drop", text)

    def test_broken_configuration_prints_no_rules(self):
        for body in ("exit 1\n", 'echo ""\n'):
            code, out = rules_of(body)
            self.assertNotEqual(code, 0)
            self.assertEqual(out, "")

    def test_the_script_is_lf(self):
        with open(os.path.join(HERE, "scansioni.sh"), "rb") as f:
            self.assertNotIn(b"\r", f.read())


if __name__ == "__main__":
    unittest.main()
