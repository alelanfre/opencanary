import unittest
from datetime import datetime, timedelta, timezone

import segnali
from segnali import add_signals

NOW = datetime(2026, 12, 30, 21, 0, 0, tzinfo=timezone.utc)


def stamp(hours=0, days=0, minutes=0):
    """ISO UTC text of NOW plus some time, in the same format as the log reader."""
    return (NOW + timedelta(days=days, hours=hours, minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def row(source, time, level="alto", user=None, password=None, device=None):
    return {"source": source, "time": time, "level": level, "user": user, "password": password, "device": device}


def sources(*addresses):
    return {a: {"attempts": 0, "automatic": None, "scan": None} for a in addresses}


def run(rows, srcs=None):
    """Rows are given oldest first here; the function wants newest first."""
    srcs = sources("10.0.0.9") if srcs is None else srcs
    page = add_signals(list(reversed(rows)), srcs, NOW)
    return srcs, page


class Defaults(unittest.TestCase):
    def test_every_source_gets_every_key(self):
        srcs, page = run([], sources("192.168.1.20", "192.168.1.21"))
        for stat in srcs.values():
            self.assertEqual(stat["slow"], None)
            self.assertEqual(stat["style"], None)
            self.assertEqual(stat["aliases"], [])
            self.assertEqual(stat["returned"], None)
        self.assertEqual(page, {"full": False, "ahead": False})

    def test_empty_and_hostile_rows_do_not_crash(self):
        rows = [
            None,
            "text",
            {},
            {"source": None, "time": None},
            {"source": ["list"], "time": stamp()},
            {"source": "10.0.0.9", "time": "not a time", "level": "alto", "password": ["x"], "device": 7},
            {"source": "10.0.0.9", "time": 12, "level": "alto", "password": "pw", "user": {"a": 1}},
            {"source": "10.0.0.9", "time": stamp(), "device": "   "},
        ]
        srcs, page = run(rows)
        self.assertEqual(srcs["10.0.0.9"]["aliases"], [])
        self.assertEqual(srcs["10.0.0.9"]["style"], None)
        self.assertEqual(page, {"full": False, "ahead": False})

    def test_unknown_source_rows_are_skipped(self):
        srcs, _ = run([row("10.9.9.9", stamp(), device="PC-SALA")], sources("10.0.0.9"))
        self.assertEqual(srcs["10.0.0.9"]["aliases"], [])
        self.assertEqual(list(srcs), ["10.0.0.9"])


class Slow(unittest.TestCase):
    def attempts(self, times, automatic=None):
        srcs = sources("10.0.0.9")
        srcs["10.0.0.9"]["automatic"] = automatic
        rows = [row("10.0.0.9", t, user="u", password="p%d" % i) for i, t in enumerate(times)]
        return run(rows, srcs)[0]["10.0.0.9"]["slow"]

    def test_five_attempts_over_three_hours_is_slow(self):
        times = [stamp(hours=0), stamp(hours=0, minutes=5), stamp(hours=1), stamp(hours=2), stamp(hours=2, minutes=30)]
        self.assertEqual(self.attempts(times), stamp(hours=2, minutes=30))

    def test_four_attempts_are_not_enough(self):
        self.assertIsNone(self.attempts([stamp(hours=0), stamp(hours=1), stamp(hours=2), stamp(hours=3)]))

    def test_two_hours_are_not_enough(self):
        self.assertIsNone(self.attempts([stamp(hours=0), stamp(hours=0, minutes=10), stamp(hours=1), stamp(hours=1, minutes=5), stamp(hours=1, minutes=9)]))

    def test_attempts_older_than_seven_days_do_not_count(self):
        old = [stamp(days=-8, hours=h) for h in (0, 1, 2)]
        recent = [stamp(hours=0), stamp(hours=0, minutes=10)]
        self.assertIsNone(self.attempts(old + recent))

    def test_seven_days_exactly_still_counts(self):
        times = [stamp(days=-7), stamp(days=-7, hours=1), stamp(days=-7, hours=2), stamp(minutes=-10), stamp()]
        self.assertEqual(self.attempts(times), stamp())

    def test_burst_is_not_slow(self):
        times = [stamp(hours=h) for h in (0, 1, 2, 3, 4)]
        self.assertIsNone(self.attempts(times, automatic=stamp(hours=4)))

    def test_only_attempts_count(self):
        srcs = sources("10.0.0.9")
        rows = [row("10.0.0.9", stamp(hours=h), level="basso") for h in range(6)]
        self.assertIsNone(run(rows, srcs)[0]["10.0.0.9"]["slow"])

    def test_unreadable_times_are_ignored(self):
        times = [stamp(hours=0), stamp(hours=1), stamp(hours=2), "broken", None]
        self.assertIsNone(self.attempts(times))


class Style(unittest.TestCase):
    def style(self, rows):
        return run(rows)[0]["10.0.0.9"]["style"]

    def test_one_user_many_passwords(self):
        rows = [row("10.0.0.9", stamp(minutes=i), user="admin", password="pw%d" % i) for i in range(5)]
        self.assertEqual(self.style(rows), "one-user")

    def test_four_passwords_are_not_enough(self):
        rows = [row("10.0.0.9", stamp(minutes=i), user="admin", password="pw%d" % i) for i in range(4)]
        self.assertIsNone(self.style(rows))

    def test_one_password_many_users(self):
        rows = [row("10.0.0.9", stamp(minutes=i), user="user%d" % i, password="same") for i in range(5)]
        self.assertEqual(self.style(rows), "one-password")

    def test_four_users_are_not_enough(self):
        rows = [row("10.0.0.9", stamp(minutes=i), user="user%d" % i, password="same") for i in range(4)]
        self.assertIsNone(self.style(rows))

    def test_mixed_is_none(self):
        rows = [row("10.0.0.9", stamp(minutes=i), user="u%d" % (i % 2), password="p%d" % i) for i in range(6)]
        self.assertIsNone(self.style(rows))

    def test_rows_without_password_do_not_count(self):
        rows = [row("10.0.0.9", stamp(minutes=i), user="admin") for i in range(9)]
        self.assertIsNone(self.style(rows))

    def test_passwords_are_never_stored_in_the_page(self):
        rows = [row("10.0.0.9", stamp(minutes=i), user="admin", password="SegretoDelloAttaccante%d" % i) for i in range(5)]
        srcs, page = run(rows)
        self.assertNotIn("SegretoDelloAttaccante", repr(srcs))
        self.assertNotIn("SegretoDelloAttaccante", repr(page))


class Aliases(unittest.TestCase):
    def test_same_computer_name_in_any_case(self):
        rows = [
            row("10.0.0.9", stamp(minutes=0), device="PC-SALA"),
            row("10.0.0.10", stamp(minutes=1), device="pc-sala"),
        ]
        srcs, _ = run(rows, sources("10.0.0.9", "10.0.0.10"))
        self.assertEqual(srcs["10.0.0.9"]["aliases"], ["10.0.0.10"])
        self.assertEqual(srcs["10.0.0.10"]["aliases"], ["10.0.0.9"])

    def test_empty_name_is_not_an_alias(self):
        rows = [row("10.0.0.9", stamp(minutes=0), device=""), row("10.0.0.10", stamp(minutes=1), device="  ")]
        srcs, _ = run(rows, sources("10.0.0.9", "10.0.0.10"))
        self.assertEqual(srcs["10.0.0.9"]["aliases"], [])
        self.assertEqual(srcs["10.0.0.10"]["aliases"], [])

    def test_no_self_alias(self):
        rows = [row("10.0.0.9", stamp(minutes=0), device="PC-SALA"), row("10.0.0.9", stamp(minutes=1), device="PC-SALA")]
        srcs, _ = run(rows)
        self.assertEqual(srcs["10.0.0.9"]["aliases"], [])

    def test_at_most_five_sorted(self):
        others = ["192.168.1.%d" % n for n in (30, 20, 40, 10, 50, 60, 70)]
        rows = [row(a, stamp(minutes=i), device="PC-X") for i, a in enumerate(others + ["192.168.1.5"])]
        srcs, _ = run(rows, sources(*others, "192.168.1.5"))
        self.assertEqual(srcs["192.168.1.5"]["aliases"], sorted(others)[:5])

    def test_aliases_are_the_smallest_across_several_names(self):
        rows = [row("192.168.1.99", stamp(minutes=0), device="A"), row("192.168.1.99", stamp(minutes=1), device="B")]
        rows += [row("192.168.1.%d" % n, stamp(minutes=2 + n), device="A") for n in range(1, 8)]
        rows += [row("192.168.1.%d" % n, stamp(minutes=20 + n), device="B") for n in range(100, 110)]
        srcs, _ = run(rows, sources(*{r["source"] for r in rows}))
        self.assertEqual(srcs["192.168.1.99"]["aliases"], ["192.168.1.1", "192.168.1.100", "192.168.1.101", "192.168.1.102", "192.168.1.103"])


class Returned(unittest.TestCase):
    def returned(self, times):
        rows = [row("10.0.0.9", t, level="basso") for t in times]
        return run(rows)[0]["10.0.0.9"]["returned"]

    def test_seven_silent_days_then_back(self):
        self.assertEqual(self.returned([stamp(days=-7), stamp(days=0)]), 7)

    def test_six_days_and_a_bit_is_not_enough(self):
        self.assertIsNone(self.returned([stamp(days=-7), stamp(hours=-1)]))

    def test_most_recent_gap_wins(self):
        times = [stamp(days=-30), stamp(days=-22), stamp(days=-20), stamp(days=-13), stamp(days=-12)]
        self.assertEqual(self.returned(times), 7)

    def test_whole_days_are_rounded_down(self):
        self.assertEqual(self.returned([stamp(days=-10, hours=-12), stamp(days=0)]), 10)

    def test_one_event_or_none(self):
        self.assertIsNone(self.returned([stamp()]))
        self.assertIsNone(self.returned([]))

    def test_unreadable_time_is_skipped(self):
        self.assertEqual(self.returned([stamp(days=-8), "broken", stamp(days=0)]), 8)


class Flags(unittest.TestCase):
    def test_ahead_after_five_minutes(self):
        self.assertTrue(run([row("10.0.0.9", stamp(minutes=6))])[1]["ahead"])

    def test_not_ahead_within_five_minutes(self):
        self.assertFalse(run([row("10.0.0.9", stamp(minutes=5))])[1]["ahead"])

    def test_full_at_five_thousand_rows(self):
        rows = [row("10.0.0.9", stamp(minutes=i % 60), level="basso") for i in range(segnali.FULL)]
        self.assertTrue(run(rows)[1]["full"])

    def test_not_full_below_five_thousand(self):
        rows = [row("10.0.0.9", stamp(minutes=i % 60), level="basso") for i in range(segnali.FULL - 1)]
        self.assertFalse(run(rows)[1]["full"])

    def test_naive_now_is_read_as_utc(self):
        page = add_signals([row("10.0.0.9", stamp(minutes=10))], sources("10.0.0.9"), datetime(2026, 12, 30, 21, 0, 0))
        self.assertTrue(page["ahead"])


class Large(unittest.TestCase):
    def test_many_rows_and_addresses_finish(self):
        rows = [row("10.0.%d.%d" % (i // 250, i % 250), stamp(minutes=i % 500), user="u", password="p%d" % (i % 7), device="PC-%d" % (i % 3)) for i in range(5000)]
        srcs = sources(*{r["source"] for r in rows})
        page = add_signals(list(reversed(rows)), srcs, NOW)
        self.assertEqual(len(srcs), 5000)
        self.assertTrue(page["full"])


if __name__ == "__main__":
    unittest.main()


def event(time, service, level="medio", tool=None, source="10.0.0.9"):
    """One row as pannello.parse_events makes it (only the keys the signals read)."""
    out = {"source": source, "time": time, "level": level, "service": service, "user": None, "password": None, "device": None}
    if tool is not None:
        out["tool"] = tool
    return out


class Tools(unittest.TestCase):
    def test_known_attack_tools_are_named(self):
        for tool in ("Hydra", "Nmap", "Impacket", "Medusa", "Ncrack"):
            with self.subTest(tool=tool):
                srcs, _ = run([event(stamp(), "Porta 22", tool=tool)])
                self.assertEqual(srcs["10.0.0.9"]["tool"], tool)

    def test_ordinary_clients_are_not_attack_tools(self):
        for tool in ("forse Impacket", "libssh (spesso Hydra)", "PuTTY", "OpenSSH (ssh del sistema)", "Paramiko", "Go", None, 7):
            with self.subTest(tool=tool):
                srcs, _ = run([event(stamp(), "SSH", tool=tool)])
                self.assertIsNone(srcs["10.0.0.9"]["tool"])

    def test_the_first_attack_tool_of_a_source_is_kept(self):
        srcs, _ = run([event(stamp(hours=-1), "SSH", tool="Hydra"), event(stamp(), "SSH", tool="Nmap")])
        self.assertEqual(srcs["10.0.0.9"]["tool"], "Hydra")

    def test_tools_of_other_sources_do_not_mix(self):
        srcs, _ = run([event(stamp(), "SSH", tool="Hydra", source="10.0.0.8")], sources("10.0.0.8", "10.0.0.9"))
        self.assertEqual(srcs["10.0.0.8"]["tool"], "Hydra")
        self.assertIsNone(srcs["10.0.0.9"]["tool"])


class Path(unittest.TestCase):
    def path(self, *rows):
        srcs, _ = run(list(rows))
        return srcs["10.0.0.9"]["path"]

    def test_login_within_an_hour_of_a_search(self):
        self.assertEqual(self.path(event(stamp(hours=-1), "Porta 135"), event(stamp(minutes=-1), "SSH", "alto")), stamp(minutes=-1))

    def test_sixty_one_minutes_is_too_late(self):
        self.assertIsNone(self.path(event(stamp(hours=-1, minutes=-1), "Porta 135"), event(stamp(), "SSH", "alto")))

    def test_each_kind_of_search_counts(self):
        for service in ("Porta 135", "Scansione di porte"):
            with self.subTest(service=service):
                self.assertIsNotNone(self.path(event(stamp(minutes=-5), service), event(stamp(), "SSH", "alto")))

    def test_opening_a_shared_folder_from_windows_is_not_a_path(self):
        self.assertIsNone(self.path(event(stamp(minutes=-1), "Nome in rete"), event(stamp(), "Condivisione file", "alto")))

    def test_login_before_the_search_is_not_a_path(self):
        self.assertIsNone(self.path(event(stamp(minutes=-5), "Porta 135"), event(stamp(minutes=-30), "SSH", "alto")))

    def test_a_medium_event_is_not_a_login(self):
        self.assertIsNone(self.path(event(stamp(minutes=-5), "Porta 135"), event(stamp(), "Porta 139", "medio")))

    def test_search_of_another_source_does_not_count(self):
        srcs, _ = run([event(stamp(minutes=-5), "Porta 135", source="10.0.0.8"), event(stamp(), "SSH", "alto")], sources("10.0.0.8", "10.0.0.9"))
        self.assertIsNone(srcs["10.0.0.9"]["path"])

    def test_no_search_no_path(self):
        self.assertIsNone(self.path(event(stamp(minutes=-5), "Pagina web", "basso"), event(stamp(), "SSH", "alto")))

    def test_unreadable_search_time_is_ignored(self):
        self.assertIsNone(self.path(event("ieri sera", "Porta 135"), event(stamp(), "SSH", "alto")))
