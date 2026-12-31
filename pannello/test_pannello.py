import json
import unittest

from pannello import parse_devices, parse_events, parse_output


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

    def test_hostile_serials_are_refused(self):
        for serial in ("x;calc;#", "$(calc)", "a|b", "a'b", "-e"):
            self.assertEqual(parse_devices(f"{serial}\tdevice\n"), [])

    def test_states(self):
        self.assertEqual(parse_output("")["state"], "disconnected")
        denied = parse_output("@@service active\n@@ip 10.0.0.2\n@@denied\n")
        self.assertEqual((denied["state"], denied["ip"]), ("denied", "10.0.0.2"))
        ok = parse_output("@@service active\n@@ip \n@@log\n" + line(3000, 1) + "\n")
        self.assertEqual((ok["state"], len(ok["events"])), ("ok", 1))


if __name__ == "__main__":
    unittest.main()
