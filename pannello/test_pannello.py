import http.client
import json
import tempfile
import threading
import unittest
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

import demo
import pannello
from pannello import (
    Handler,
    Server,
    analyse,
    demo_body,
    parse_devices,
    parse_events,
    parse_output,
    usb_problem,
)

BASE = datetime(2026, 12, 30, 21, 0, 0)


def at(kind, seconds, port=445, src="10.0.0.9", src_port=1, **data):
    """Like line(), but with any number of seconds after BASE."""
    when = BASE + timedelta(seconds=seconds)
    return json.dumps(
        {
            "logtype": kind,
            "utc_time": when.strftime("%Y-%m-%d %H:%M:%S.%f"),
            "src_host": src,
            "src_port": src_port,
            "dst_port": port,
            "logdata": data,
        }
    )


def line(kind, second, port=80, src_port=1, **data):
    return json.dumps(
        {
            "logtype": kind,
            "utc_time": f"2026-12-30 21:00:{second:02}.000001",
            "src_host": "10.0.0.9",
            "src_port": src_port,
            "dst_port": port,
            "logdata": data,
        }
    )


class PanelTest(unittest.TestCase):
    def test_ssh_connection_becomes_one_row_per_password(self):
        rows = parse_events(
            [
                line(4000, 1, 22),
                line(4001, 2, 22, REMOTEVERSION="SSH-2.0-x"),
                line(4002, 3, 22, USERNAME="root", PASSWORD="a"),
                line(4002, 4, 22, USERNAME="root", PASSWORD="b"),
                line(4000, 5, 22, src_port=2),
            ]
        )
        self.assertEqual([r["password"] for r in rows], [None, "b", "a"])
        self.assertEqual([r["level"] for r in rows], ["medio", "alto", "alto"])

    def test_late_password_gets_its_own_time(self):
        rows = parse_events(
            [line(4000, 1, 22), line(3000, 5, src_port=3),
             line(4002, 9, 22, USERNAME="root", PASSWORD="a")]
        )
        self.assertEqual([r["time"][17:19] for r in rows], ["09", "05"])

    def test_share_connection_and_login_is_one_alto_row(self):
        rows = parse_events(
            [line(99000, 1, 445), line(99001, 2, 445, USERNAME="ale", DOMAIN="", WORKSTATION="PC-CASA")]
        )
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["level"], rows[0]["user"], rows[0]["device"]), ("alto", "ale", "PC-CASA"))
        self.assertIsNone(rows[0]["password"])

    def test_anonymous_share_access_stays_medio(self):
        rows = parse_events([line(99000, 1, 445), line(99001, 2, 445, USERNAME="", DOMAIN="", WORKSTATION="")])
        self.assertEqual([r["level"] for r in rows], ["medio"])
        self.assertIsNone(rows[0]["device"])

    def test_share_connection_alone_is_medio(self):
        rows = parse_events([line(99000, 1, 445)])
        self.assertEqual((len(rows), rows[0]["level"]), (1, "medio"))

    def test_two_share_logins_on_one_connection_are_two_rows(self):
        rows = parse_events(
            [line(99000, 1, 445), line(99001, 2, 445, USERNAME="a", DOMAIN="", WORKSTATION=""),
             line(99001, 3, 445, USERNAME="b", DOMAIN="", WORKSTATION="")]
        )
        self.assertEqual(sorted(r["user"] for r in rows), ["a", "b"])
        self.assertEqual([r["level"] for r in rows], ["alto", "alto"])

    def test_rdp_connection_alone_is_medio(self):
        rows = parse_events([line(99002, 1, 3389, USERNAME="ale")])
        self.assertEqual(
            (rows[0]["service"], rows[0]["level"], rows[0]["user"]),
            ("Desktop remoto", "medio", "ale"),
        )
        self.assertEqual(rows[0]["what"], "Si è collegato a Desktop remoto, senza provare ad accedere")
        self.assertIsNone(parse_events([line(99002, 1, 3389, USERNAME="")])[0]["user"])

    def test_rdp_login_joins_its_connection(self):
        rows = parse_events(
            [line(99002, 1, 3389), line(99003, 2, 3389, USERNAME="ale", DOMAIN="", WORKSTATION="PC-CASA")]
        )
        self.assertEqual(len(rows), 1)
        self.assertEqual(
            (rows[0]["level"], rows[0]["what"], rows[0]["user"], rows[0]["device"]),
            ("alto", "Ha provato ad accedere", "ale", "PC-CASA"),
        )
        self.assertEqual(rows[0]["time"][17:19], "02")

    def test_two_rdp_logins_on_one_connection_are_two_rows(self):
        rows = parse_events(
            [line(99002, 1, 3389), line(99003, 2, 3389, USERNAME="a", WORKSTATION=""),
             line(99003, 3, 3389, USERNAME="b", WORKSTATION="")]
        )
        self.assertEqual(sorted(r["user"] for r in rows), ["a", "b"])
        self.assertEqual([r["level"] for r in rows], ["alto", "alto"])

    def test_anonymous_rdp_login_stays_medio(self):
        rows = parse_events([line(99002, 1, 3389), line(99003, 2, 3389, USERNAME="", WORKSTATION="PC")])
        self.assertEqual(len(rows), 1)
        self.assertEqual(
            (rows[0]["level"], rows[0]["what"], rows[0]["user"]),
            ("medio", "Ha chiesto di entrare senza dare un nome", None),
        )
        self.assertEqual(rows[0]["device"], "PC")

    def test_login_without_connection_row_still_shows(self):
        rows = parse_events([line(99003, 1, 3389, USERNAME="x")])
        self.assertEqual((len(rows), rows[0]["level"], rows[0]["service"]), (1, "alto", "Desktop remoto"))

    def test_rdp_and_share_on_same_port_pair_stay_apart(self):
        rows = parse_events([line(99000, 1, 445), line(99002, 2, 3389)])
        self.assertEqual(sorted(r["service"] for r in rows), ["Condivisione file", "Desktop remoto"])

    def test_old_14001_rows_still_work(self):
        rows = parse_events([line(14001, 1, 3389, USERNAME="ale")])
        self.assertEqual(
            (rows[0]["service"], rows[0]["level"], rows[0]["user"]),
            ("Desktop remoto", "alto", "ale"),
        )

    def test_odd_lines_do_not_break_the_page(self):
        rows = parse_events(
            ["", "{cut", "[]", line(1001, 1), line(14001, 2, 3389, USERNAME=None),
             json.dumps({"logtype": 3001, "logdata": "x"}), line(777, 3)]
        )
        self.assertEqual(len(rows), 3)

    def test_only_ready_devices_are_used(self):
        output = "List of devices attached\nboard1\tdevice\nphone\tunauthorized\n\n"
        self.assertEqual(parse_devices(output), ["board1"])

    def test_usb_problem(self):
        self.assertEqual(usb_problem("List of devices attached\nSER1\tunauthorized\n\n"), "unauthorized")
        self.assertEqual(usb_problem("  SER1   unauthorized  \n"), "unauthorized")
        self.assertEqual(usb_problem("List of devices attached\n\n"), "disconnected")
        self.assertEqual(usb_problem("List of devices attached\nPHONE\tdevice\n"), "disconnected")
        self.assertEqual(usb_problem("SER1\toffline\n"), "disconnected")
        self.assertEqual(usb_problem(""), "disconnected")

    def test_hostile_serials_are_refused(self):
        for serial in ("x;calc;#", "$(calc)", "a|b", "a'b", "-e"):
            self.assertEqual(parse_devices(f"{serial}\tdevice\n"), [])

    def test_states(self):
        self.assertEqual(parse_output("")["state"], "disconnected")
        denied = parse_output("@@service active\n@@ip 10.0.0.2\n@@denied\n")
        self.assertEqual((denied["state"], denied["ip"]), ("denied", "10.0.0.2"))
        ok = parse_output("@@service active\n@@ip \n@@log\n" + line(3000, 1) + "\n")
        self.assertEqual((ok["state"], len(ok["events"])), ("ok", 1))


class AnalyseTest(unittest.TestCase):
    def test_router_is_read(self):
        out = parse_output("@@service active\n@@ip 192.168.1.60\n@@router 192.168.1.1\n@@log\n")
        self.assertEqual(out["router"], "192.168.1.1")

    def test_missing_router_is_none(self):
        for head in ("@@router \n", "@@router\n", ""):
            out = parse_output(f"@@service active\n@@ip 10.0.0.2\n{head}@@denied\n")
            self.assertIsNone(out["router"])

    def test_equal_events_within_120_seconds_share_a_group(self):
        rows = parse_events([at(18001, s) for s in (0, 100, 200)])
        analyse(rows)
        self.assertEqual(len({r["group"] for r in rows}), 1)

    def test_gap_beyond_120_seconds_splits_the_group(self):
        rows = parse_events([at(18001, 0), at(18001, 130)])
        analyse(rows)
        self.assertEqual(len({r["group"] for r in rows}), 2)

    def test_other_events_do_not_split_a_group(self):
        rows = parse_events([at(18001, 0), at(18001, 10, 139), at(18001, 20)])
        analyse(rows)
        groups = [r["group"] for r in rows if r["service"] == "Porta 445"]
        self.assertEqual((len(groups), len(set(groups))), (2, 1))

    def test_ten_alerts_in_five_minutes_are_automatic(self):
        rows = parse_events([at(3001, s, 80, USERNAME="a", PASSWORD="b") for s in range(0, 271, 30)])
        stat = analyse(rows)["10.0.0.9"]
        self.assertEqual((stat["attempts"], stat["automatic"]), (10, rows[0]["time"]))

    def test_nine_alerts_are_not_automatic(self):
        rows = parse_events([at(3001, s, 80, USERNAME="a", PASSWORD="b") for s in range(0, 241, 30)])
        self.assertIsNone(analyse(rows)["10.0.0.9"]["automatic"])

    def test_four_services_in_a_minute_are_a_scan(self):
        rows = parse_events([at(18001, s, p) for s, p in ((0, 21), (15, 23), (30, 135), (45, 445))])
        self.assertEqual(analyse(rows)["10.0.0.9"]["scan"], rows[0]["time"])

    def test_a_port_scan_is_an_event_and_marks_the_source(self):
        rows = parse_events([at(99010, 0, port=-1, PORTS=list(range(80, 130)), COUNT=60)])
        self.assertEqual((rows[0]["service"], rows[0]["level"]), ("Scansione di porte", "medio"))
        self.assertTrue(rows[0]["ports"].endswith("91 e altre 48"), rows[0]["ports"])
        self.assertEqual(analyse(rows)["10.0.0.9"]["scan"], rows[0]["time"])
        for bad in ({}, {"PORTS": "x", "COUNT": None}, {"PORTS": [None, 80]}):
            self.assertIn(parse_events([at(99010, 0, port=-1, **bad)])[0]["ports"], (None, "80"))

    def test_three_services_are_not_a_scan(self):
        rows = parse_events([at(18001, s, p) for s, p in ((0, 21), (15, 23), (30, 135))])
        self.assertIsNone(analyse(rows)["10.0.0.9"]["scan"])

    def test_ids_are_unique_on_many_events(self):
        events = parse_output(demo.output("molti", datetime.now(timezone.utc)))["events"]
        self.assertEqual(len({r["id"] for r in events}), len(events))

    def test_ids_match_between_two_reads(self):
        lines = [at(18001, 0, 21), at(18001, 0, 21), at(3001, 5, 80, USERNAME="a", PASSWORD="b")]
        reads = []
        for _ in range(2):
            rows = parse_events(lines)
            analyse(rows)
            reads.append([r["id"] for r in rows])
        self.assertEqual(reads[0], reads[1])

    def test_duplicate_ids_get_a_counter(self):
        rows = parse_events([at(18001, 0, 21), at(18001, 0, 21)])
        analyse(rows)
        base = f"{rows[0]['time']}|10.0.0.9|Porta 21"
        self.assertEqual(sorted(r["id"] for r in rows), [base, base + "|1"])

    def test_id_stays_when_a_login_updates_the_row(self):
        for opened, login, port in ((4000, 4002, 22), (99000, 99001, 445), (99002, 99003, 3389)):
            log = [at(opened, 0, port), at(login, 30, port, USERNAME="a", PASSWORD="b")]
            before, after = parse_events(log[:1]), parse_events(log)
            analyse(before), analyse(after)
            self.assertEqual((before[0]["level"], after[0]["level"]), ("medio", "alto"))
            self.assertEqual(before[0]["id"], after[0]["id"])

    def test_unreadable_time_does_not_crash(self):
        bad = json.dumps(
            {"logtype": 3001, "utc_time": "non so", "src_host": "10.0.0.9", "src_port": 1,
             "dst_port": 80, "logdata": {"USERNAME": "a", "PASSWORD": "b"}}
        )
        rows = parse_events([bad] + [at(3001, s, 80, USERNAME="a", PASSWORD="b") for s in range(0, 241, 30)])
        stat = analyse(rows)["10.0.0.9"]
        self.assertEqual((stat["attempts"], stat["automatic"]), (10, None))  # 9 readable + 1 unreadable
        self.assertTrue(all(r["group"] for r in rows))


class WifiTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        folder = mock.patch.object(pannello, "WIFI_DIR", Path(temp.name))
        folder.start()
        self.addCleanup(folder.stop)

    def read(self, usb, wifi=""):
        """read_board() with a fake cable and a fake ssh answer."""
        with (mock.patch.object(pannello, "read_usb", return_value=usb),
              mock.patch.object(pannello, "run_command", return_value=wifi) as ssh):
            return pannello.read_board(), ssh

    def test_cable_wins_and_updates_the_address(self):
        pannello.save_wifi("192.168.1.30")
        result, ssh = self.read({"state": "ok", "ip": "192.168.1.31", "events": []})
        self.assertEqual(result["via"], "usb")
        self.assertEqual(pannello.wifi_address(), "192.168.1.31")
        ssh.assert_not_called()

    def test_without_setup_the_cable_problem_is_shown(self):
        result, ssh = self.read({"state": "no-adb", "events": []})
        self.assertEqual(result["state"], "no-adb")
        ssh.assert_not_called()
        self.read({"state": "ok", "ip": "192.168.1.31", "events": []})
        self.assertIsNone(pannello.wifi_address())  # a cable reading does not set it up

    def test_wifi_answers_when_the_cable_is_missing(self):
        pannello.save_wifi("192.168.1.30")
        answer = "@@service active\n@@ip 192.168.1.30\n@@router 192.168.1.1\n@@log\n"
        result, ssh = self.read({"state": "disconnected", "events": []}, answer)
        self.assertEqual((result["state"], result["via"]), ("ok", "wifi"))
        self.assertIn("StrictHostKeyChecking=yes", ssh.call_args.args)
        self.assertEqual(ssh.call_args.args[-1], "canary-lettura@192.168.1.30")
        for bad in ("", "@@service active\n@@denied\n"):
            self.assertEqual(self.read({"state": "no-adb", "events": []}, bad)[0]["state"], "no-wifi")

    def test_a_damaged_address_is_ignored(self):
        (pannello.WIFI_DIR / "indirizzo").write_text("-oProxyCommand=calc", "ascii")
        self.assertIsNone(pannello.wifi_address())


class DemoTest(unittest.TestCase):
    def test_every_scene_parses_to_its_state(self):
        expected = {"tranquillo": "ok", "router": "ok", "attacco": "ok", "molti": "ok",
                    "settimane": "ok", "vuoto": "ok", "scollegata": "disconnected",
                    "autorizzazione": "denied", "usb": "disconnected", "senza-adb": "disconnected",
                    "senza-wifi": "disconnected", "scansione": "ok", "lento": "ok",
                    "rientro": "ok", "ostile": "ok", "spento": "ok", "strumenti": "ok"}
        self.assertEqual(set(expected), set(demo.SCENES))
        now = datetime.now(timezone.utc)
        for name, state in expected.items():
            with self.subTest(scene=name):
                self.assertEqual(parse_output(demo.output(name, now))["state"], state)
        self.assertEqual(parse_output(demo.output("router", now))["router"], "192.168.1.1")
        self.assertEqual(len(parse_output(demo.output("molti", now))["events"]), 5000)

    def test_demo_states_are_applied_to_the_answer(self):
        expected = {"usb": ("unauthorized", None), "senza-adb": ("no-adb", None),
                    "senza-wifi": ("no-wifi", None),
                    "autorizzazione": ("denied", "DEMO")}
        for name, (state, serial) in expected.items():
            with self.subTest(scene=name):
                result = json.loads(demo_body(name))
                self.assertEqual(result["state"], state)
                self.assertEqual(result.get("serial"), serial)

    def test_weeks_scene_spreads_events_over_20_days(self):
        now = datetime.now(timezone.utc)
        events = parse_output(demo.output("settimane", now))["events"]
        self.assertTrue(150 <= len(events) <= 250, len(events))
        self.assertTrue(all(r["source"].startswith("192.168.1.") for r in events))
        days = Counter(r["time"][:10] for r in events)
        self.assertEqual(len(days), 17)  # three empty days
        self.assertGreaterEqual(max(days.values()), 50)


class HttpTest(unittest.TestCase):
    def setUp(self):
        self.server = Server(("127.0.0.1", 0), Handler)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)  # runs before server_close
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        patch = mock.patch("pannello.PORT", self.port)
        patch.start()
        self.addCleanup(patch.stop)

    def get(self, path, host=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request("GET", path, headers={"Host": host or f"localhost:{self.port}"})
        reply = conn.getresponse()
        body = reply.read()
        conn.close()
        return reply.status, reply.getheader("Content-Type"), body

    def test_pages_and_refusals(self):
        self.assertEqual(self.get("/")[:2], (200, "text/html; charset=utf-8"))
        self.assertEqual(self.get("/stile.css")[:2], (200, "text/css; charset=utf-8"))
        self.assertEqual(self.get("/app.js?x=1")[:2], (200, "text/javascript; charset=utf-8"))
        self.assertEqual(self.get("/testi.js")[:2], (200, "text/javascript; charset=utf-8"))
        self.assertEqual(self.get("/grafici.js")[:2], (200, "text/javascript; charset=utf-8"))
        self.assertEqual(self.get("/impostazioni.js")[:2], (200, "text/javascript; charset=utf-8"))
        self.assertEqual(self.get("/pannello.py")[0], 404)
        self.assertEqual(self.get("/../pannello.py")[0], 404)
        self.assertEqual(self.get("/", host=f"evil.example:{self.port}")[0], 403)

    def test_demo_api_answers_without_the_board(self):
        with mock.patch("pannello.DEMO", True):
            status, _, body = self.get("/api/eventi?scena=router")
        result = json.loads(body)
        self.assertEqual((status, result["state"], result["demo"], result["pc"]), (200, "ok", True, "192.168.1.50"))


class CutLog(unittest.TestCase):
    """The page must say so when `tail` left older lines out."""

    def full(self, lines):
        return parse_output("@@service active\n@@ip \n@@log\n" + "\n".join(lines) + "\n")["full"]

    def test_lines_are_counted_before_they_become_rows(self):
        login = json.dumps({"logtype": 4002, "utc_time": "2026-12-30 21:00:00.000000", "src_host": "10.0.0.9", "src_port": 1, "logdata": {}})
        opened = json.dumps({"logtype": 4000, "utc_time": "2026-12-30 20:59:00.000000", "src_host": "10.0.0.9", "src_port": 1, "logdata": {}})
        self.assertTrue(self.full([opened, login] * 2500))
        self.assertFalse(self.full([login] * 4999))

    def test_scans_have_their_own_limit(self):
        scan = json.dumps({"logtype": 99010, "utc_time": "2026-12-30 21:00:00.000000", "src_host": "10.0.0.9", "logdata": {}})
        self.assertTrue(self.full([scan] * 1000))
        self.assertFalse(self.full([scan] * 999))

    def test_limits_are_those_of_the_command(self):
        self.assertIn(f"-n {pannello.FULL} /var/log/canary/", pannello.REMOTE)
        self.assertIn(f"-n {pannello.FULL_SCANS} /var/log/canary-scansioni/", pannello.REMOTE)


if __name__ == "__main__":
    unittest.main()


class NewEventsTest(unittest.TestCase):
    def test_key_attempt_is_an_alto_ssh_row_with_fingerprint(self):
        rows = parse_events([line(4000, 1, 22), line(4001, 2, 22, REMOTEVERSION="SSH-2.0-x"),
                             line(99004, 3, 22, USERNAME="root", KEYTYPE="ssh-ed25519", FINGERPRINT="SHA256:abc", REMOTEVERSION="SSH-2.0-x")])
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["service"], rows[0]["level"], rows[0]["what"]), ("SSH", "alto", "Ha provato a entrare con una chiave"))
        self.assertEqual((rows[0]["fingerprint"], rows[0]["user"], rows[0]["password"]), ("SHA256:abc", "root", None))

    def test_several_keys_on_one_connection_stay_one_row(self):
        rows = parse_events([line(4000, 1, 22), line(99004, 2, 22, FINGERPRINT="A"), line(99004, 3, 22, FINGERPRINT="B")])
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["fingerprint"], "B")

    def test_key_after_password_keeps_the_password(self):
        rows = parse_events([line(4000, 1, 22), line(4002, 2, 22, USERNAME="root", PASSWORD="a"), line(99004, 3, 22, FINGERPRINT="K")])
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["what"], rows[0]["password"], rows[0]["user"], rows[0]["fingerprint"]), ("Ha provato ad accedere", "a", "root", "K"))

    def test_password_after_key_joins_the_row_and_keeps_the_fingerprint(self):
        rows = parse_events([line(4000, 1, 22), line(99004, 2, 22, FINGERPRINT="F"), line(4002, 3, 22, USERNAME="r", PASSWORD="p")])
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["password"], rows[0]["fingerprint"]), ("p", "F"))

    def test_second_password_after_a_key_gets_its_own_row(self):
        rows = parse_events([line(4000, 1, 22), line(99004, 2, 22, FINGERPRINT="F"), line(4002, 3, 22, PASSWORD="a"), line(4002, 4, 22, PASSWORD="b")])
        self.assertEqual(sorted(r["password"] for r in rows), ["a", "b"])

    def test_port_135_actions_in_words(self):
        cases = {"elenco": "Ha chiesto l’elenco dei servizi", "nome": "Ha chiesto il nome del PC",
                 "bind": "Si è collegato ai servizi di Windows", "collegamento": "Si è collegato ai servizi di Windows",
                 "estraneo": "Ha mandato dati che i servizi di Windows non capiscono", "boh": "Ha bussato alla porta 135 (servizi di Windows)"}
        for action, text in cases.items():
            with self.subTest(action=action):
                (row,) = parse_events([line(99005, 1, 135, src_port=5, ACTION=action, INTERFACE="e1af")])
                self.assertEqual((row["service"], row["level"], row["what"]), ("Porta 135", "medio", text))

    def test_port_139_uses_the_declared_name_as_device(self):
        (row,) = parse_events([line(99006, 1, 139, CALLING="PC-DEMO", CALLED="*SMBSERVER")])
        self.assertEqual((row["service"], row["level"], row["device"]), ("Porta 139", "medio", "PC-DEMO"))
        (row,) = parse_events([line(99006, 1, 139, CALLING="", CALLED="*SMBSERVER")])
        self.assertIsNone(row["device"])

    def test_name_lookups_are_basso_and_never_a_scan(self):
        rows = parse_events([line(99007, i, 137, PROTOCOL="NetBIOS", QUERY="DESKTOP-TEST000", TYPE="nome") for i in range(1, 6)])
        self.assertEqual({(r["service"], r["level"], r["what"]) for r in rows},
                         {("Nome in rete", "basso", "Ha cercato il nome del finto PC")})
        self.assertEqual(rows[0]["protocol"], "NetBIOS")
        self.assertEqual(rows[0]["asked"], "DESKTOP-TEST000")
        self.assertIsNone(analyse(rows)["10.0.0.9"]["scan"])

    def test_three_services_and_name_lookups_are_not_a_scan(self):
        rows = parse_events([line(18001, 1, 135), line(18001, 2, 139), line(18001, 3, 445),
                             line(99007, 4, 137, TYPE="stato"), line(99007, 5, 5355, TYPE="indirizzo")])
        self.assertIsNone(analyse(rows)["10.0.0.9"]["scan"])  # three real services and two lookups

    def test_port_7680_is_basso(self):
        (row,) = parse_events([line(99009, 1, 7680)])
        self.assertEqual((row["service"], row["level"], row["what"]), ("Porta 7680", "basso", "Ha bussato alla porta 7680 (Ottimizzazione recapito)"))

    def test_long_and_odd_new_texts_are_cut_or_ignored(self):
        rows = parse_events([line(99007, 1, 137, QUERY="x" * 400, TYPE=["nome"], PROTOCOL={"a": 1}),
                             line(99008, 2, 445, src_port=9, ACTION=["x"], CLIENT={"a": 1}, DIALECT=None)])
        name = next(r for r in rows if r["service"] == "Nome in rete")
        share = next(r for r in rows if r["service"] == "Condivisione file")
        self.assertEqual(len(name["asked"]), 256)
        self.assertEqual(name["what"], "Ha cercato un nome sulla rete")
        self.assertNotIn("protocol", name)
        self.assertEqual(share["what"], "Ha mandato dati alla condivisione file")
        self.assertNotIn("tool", share)

    def test_share_probe_without_login_is_one_row(self):
        rows = parse_events([line(99000, 1, 445, src_port=7), line(99008, 2, 445, src_port=7, ACTION="SMB1", CLIENT="Nmap", DIALECT="")])
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["service"], rows[0]["level"], rows[0]["what"]), ("Condivisione file", "medio", "Ha cercato una vecchia falla di Windows (SMB1)"))
        self.assertEqual(rows[0]["tool"], "Nmap")
        self.assertNotIn("dialect", rows[0])

    def test_share_probe_alone_makes_its_own_row(self):
        (row,) = parse_events([line(99008, 1, 445, src_port=3, ACTION="dialetti")])
        self.assertEqual((row["service"], row["what"]), ("Condivisione file", "Ha chiesto quali versioni della condivisione file usa il PC e se n’è andato"))

    def test_share_note_never_downgrades_a_login(self):
        rows = parse_events([line(99000, 1, 445, src_port=8), line(99001, 2, 445, src_port=8, USERNAME="ale", DOMAIN="", WORKSTATION="PC-CASA"),
                             line(99008, 3, 445, src_port=8, ACTION="SMB1")])
        self.assertEqual((rows[0]["level"], rows[0]["what"]), ("alto", "Ha provato ad accedere"))

    def test_scan_kinds_in_words(self):
        cases = {"nascosta": "Ha cercato porte aperte di nascosto", "udp": "Ha cercato porte aperte (UDP)", "normale": "Ha cercato porte aperte", None: "Ha cercato porte aperte"}
        for kind, text in cases.items():
            with self.subTest(kind=kind):
                extra = {} if kind is None else {"KIND": kind}
                (row,) = parse_events([at(99010, 0, port=-1, PORTS=[21, 80], COUNT=2, **extra)])
                self.assertEqual((row["what"], row["ports"]), (text, "21, 80"))

    def test_tools_and_dialects_are_read_from_the_logins(self):
        smb = parse_events([line(99001, 1, 445, USERNAME="u", DOMAIN="", WORKSTATION="PC", CLIENT="Impacket", DIALECT="3.1.1")])
        self.assertEqual((smb[0]["tool"], smb[0]["dialect"]), ("Impacket", "3.1.1"))
        rdp = parse_events([line(99003, 1, 3389, USERNAME="admin", CLIENT="Hydra")])
        self.assertEqual(rdp[0]["tool"], "Hydra")
        ssh = parse_events([line(4000, 1, 22), line(4001, 2, 22, REMOTEVERSION="SSH-2.0-libssh", CLIENT="libssh (spesso Hydra)")])
        self.assertEqual(ssh[0]["tool"], "libssh (spesso Hydra)")

    def test_old_rows_have_no_new_keys(self):
        rows = parse_events([line(4000, 1, 22), line(99000, 2, 445), line(99002, 3, 3389)])
        for row in rows:
            for key in ("tool", "dialect", "fingerprint", "protocol", "asked"):
                self.assertNotIn(key, row)
