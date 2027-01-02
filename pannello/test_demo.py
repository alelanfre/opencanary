import ipaddress
import json
import unittest
from datetime import datetime, timezone

import demo
from pannello import parse_events, parse_output, read_time

NOW = datetime(2026, 12, 31, 12, 0, 0, tzinfo=timezone.utc)  # the same "now" for every check


def result(name):
    return parse_output(demo.output(name, NOW))


def rows(name, **wanted):
    """Event rows of a scene whose fields equal the given values."""
    return [r for r in result(name)["events"] if all(r.get(k) == v for k, v in wanted.items())]


class EveryScene(unittest.TestCase):
    def test_parse_output_is_json_serializable(self):
        for name in demo.SCENES:
            with self.subTest(scene=name):
                json.dumps(result(name))

    def test_events_are_newest_first(self):
        for name in demo.SCENES:
            with self.subTest(scene=name):
                times = [r["time"] for r in result(name)["events"]]
                self.assertEqual(times, sorted(times, reverse=True))

    def test_only_private_invented_addresses(self):
        for name in demo.SCENES:
            with self.subTest(scene=name):
                found = result(name)
                addresses = [r["source"] for r in found["events"]] + list(found["sources"])
                addresses += [found.get("ip"), found.get("router")]
                for address in addresses:
                    if address is None:
                        continue
                    self.assertTrue(address.startswith("192.168.1."), address)
                    self.assertTrue(ipaddress.ip_address(address).is_private, address)

    def test_same_now_gives_the_same_scene(self):
        for name in demo.SCENES:
            with self.subTest(scene=name):
                self.assertEqual(demo.output(name, NOW), demo.output(name, NOW))
                log = demo.output(name, NOW).partition("@@log\n")[2].splitlines()
                self.assertEqual(parse_events(log), parse_events(log))


class SlowScene(unittest.TestCase):
    def test_two_passwords_every_three_to_five_hours_for_four_days(self):
        attempts = [read_time(r["time"]) for r in rows("lento", service="SSH", level="alto")]
        self.assertEqual(len({r["source"] for r in rows("lento", service="SSH")}), 1)
        # two passwords per connection; a connection starts a new group after an hour
        groups, last = [], None
        for when in sorted(attempts):
            if last is None or (when - last).total_seconds() > 3600:
                groups.append([])
            groups[-1].append(when)
            last = when
        self.assertTrue(len(groups) >= 20, len(groups))
        self.assertTrue(all(len(g) == 2 for g in groups), [len(g) for g in groups])
        gaps = [(b[0] - a[0]).total_seconds() for a, b in zip(groups, groups[1:])]
        self.assertTrue(all(3 * 3600 <= g <= 5 * 3600 for g in gaps), gaps)
        span = (groups[-1][0] - groups[0][0]).total_seconds()
        self.assertTrue(span <= 4 * 86400, span)


class ReturnScene(unittest.TestCase):
    def test_silent_for_twelve_days_then_back(self):
        times = sorted(read_time(r["time"]) for r in rows("rientro", source="192.168.1.95"))
        gaps = [(b - a).total_seconds() for a, b in zip(times, times[1:])]
        self.assertTrue(max(gaps) >= 12 * 86400, max(gaps))

    def test_same_computer_name_from_two_addresses(self):
        found = rows("rientro", device="PC-SCONOSCIUTO")
        self.assertEqual({r["source"] for r in found}, {"192.168.1.95", "192.168.1.96"})


class HostileScene(unittest.TestCase):
    def test_hostile_text_is_kept_as_plain_text(self):
        events = result("ostile")["events"]
        users = {r["user"] for r in events}
        passwords = {r["password"] for r in events}
        for text in ("<img src=x onerror=alert(1)>", "\u202eadmin", "=CMD('calc')",
                     "riga 1\nriga 2", "emoji 🙈", "a" * 300):
            with self.subTest(text=text[:20]):
                self.assertIn(text, users)
        self.assertIn("", passwords)
        self.assertIn("12345", {r["device"] for r in events})

    def test_unreadable_times_do_not_break_the_page(self):
        events = result("ostile")["events"]
        self.assertTrue(any(read_time(r["time"]) is None for r in events))
        self.assertTrue(all(isinstance(r["time"], str) for r in events))


class OffScene(unittest.TestCase):
    def test_log_is_readable_but_service_is_inactive(self):
        found = result("spento")
        self.assertEqual(found["service"], "inactive")
        self.assertEqual(found["state"], "ok")
        self.assertTrue(found["events"])


class ToolsScene(unittest.TestCase):
    def test_every_new_kind_of_event_is_in_the_scene(self):
        found = result("strumenti")
        services = {r["service"] for r in found["events"]}
        for service in ("SSH", "Porta 135", "Porta 139", "Nome in rete", "Porta 7680", "Condivisione file", "Scansione di porte"):
            with self.subTest(service=service):
                self.assertIn(service, services)
        self.assertEqual(len(rows("strumenti", fingerprint=None)), len(found["events"]) - 1)  # only the key attempt has one
        self.assertTrue(rows("strumenti", tool="Nmap") and rows("strumenti", tool="Hydra") and rows("strumenti", dialect="3.1.1"))
        self.assertTrue(rows("strumenti", what="Ha cercato porte aperte di nascosto") and rows("strumenti", what="Ha cercato porte aperte (UDP)"))

    def test_the_tool_scene_has_a_search_then_a_login(self):
        found = result("strumenti")
        tool = [r for r in found["events"] if r["source"] == "192.168.1.74"]
        self.assertTrue(any(r["service"] == "Porta 135" for r in tool))
        self.assertTrue(any(r["level"] == "alto" for r in tool))
        self.assertIsNotNone(found["sources"]["192.168.1.74"]["path"])
        self.assertEqual(found["sources"]["192.168.1.78"]["tool"], "Impacket")
        self.assertIsNone(found["sources"]["192.168.1.74"]["tool"])  # libssh is only a guess


if __name__ == "__main__":
    unittest.main()
