"""Tests for wifi.py. adb is replaced by a fake: no board, no real home folder."""

import contextlib
import importlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import pannello
import wifi

MAC = "00:11:22:33:44:55"
KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAA canary"
BOARD = {"state": "ok", "serial": "ABC123", "ip": "192.168.1.30", "pc": "192.168.1.20", "service": "active"}


class FakeAdb:
    """Answers like a board: the first word of `replies` found in a shell command gives the reply."""

    def __init__(self, replies):
        self.replies = replies
        self.calls = []
        self.pushed = {}  # file name -> bytes, as they were when pushed

    def __call__(self, *command, **options):
        self.calls.append(command)
        if command[0] == "push":
            source = Path(command[1])
            self.pushed[source.name] = source.read_bytes()
            return mock.Mock(returncode=0, stdout=b"")
        for word, reply in self.replies.items():
            if word in command[-1]:
                return mock.Mock(returncode=0, stdout=reply.encode())
        return mock.Mock(returncode=0, stdout=b"")

    def shell(self):
        return [command[-1] for command in self.calls if command[0] == "shell"]


class Base(unittest.TestCase):
    def patch(self, owner, name, new):
        patcher = mock.patch.object(owner, name, new)
        patcher.start()
        self.addCleanup(patcher.stop)

    def make_fake(self, **replies):
        self.adb = FakeAdb(replies)
        self.patch(wifi, "adb", self.adb)
        return self.adb


class SetupTest(Base):
    def setUp(self):
        home = tempfile.TemporaryDirectory()
        self.addCleanup(home.cleanup)
        root = Path(home.name)
        self.folder = root / "folder"
        self.folder.mkdir()
        self.wifi_dir = root / "wifi"
        self.wifi_dir.mkdir()
        (self.wifi_dir / "chiave").write_text("private key, never sent")
        (self.wifi_dir / "chiave.pub").write_text(KEY + "\n")
        ssh = root / "ssh.exe"
        ssh.write_text("")
        self.patch(pannello, "SSH", str(ssh))
        self.patch(pannello, "WIFI_DIR", self.wifi_dir)
        self.patch(pannello, "read_wifi", mock.Mock(return_value={"state": "ok", "events": [1, 2]}))
        self.make_fake(**{
            "ip neigh": f"192.168.1.20 dev wlan0 lladdr {MAC} REACHABLE",
            "host_key.pub": KEY,
            "systemctl": "active",
            "scansioni.log": "si",
            "cat /etc/canary-lettura/leggi.sh": f"#!/bin/sh\n{pannello.REMOTE}",
        })

    def run_setup(self, scans):
        with contextlib.redirect_stdout(io.StringIO()):
            wifi.setup(self.folder, dict(BOARD), scans)

    def test_scans_use_one_sudo_call(self):
        self.run_setup(scans=True)
        sudo = [text for text in self.adb.shell() if "sudo" in text]
        self.assertEqual(sudo, [
            f"sudo sh -c 'bash {wifi.REMOTE_DIR}/scansioni.sh && bash {wifi.REMOTE_DIR}/accesso-wifi.sh {MAC}'"
        ])

    def test_plain_setup_is_unchanged(self):
        self.run_setup(scans=False)
        sudo = [text for text in self.adb.shell() if "sudo" in text]
        self.assertEqual(sudo, [f"sudo bash {wifi.REMOTE_DIR}/accesso-wifi.sh {MAC}"])
        self.assertNotIn("scansioni.sh", self.adb.pushed)

    def test_pushed_files_have_unix_line_endings(self):
        self.run_setup(scans=True)
        for name in ("accesso-wifi.sh", "scansioni.sh", "scansioni.py", "chiave.pub", "leggi.sh"):
            self.assertIn(name, self.adb.pushed)
            self.assertNotIn(b"\r", self.adb.pushed[name], name)
        self.assertNotIn("chiave", self.adb.pushed)  # the private key never leaves this PC

    def test_failing_scan_check_stops_before_success(self):
        self.adb.replies["systemctl"] = "inactive"
        with self.assertRaises(SystemExit):
            self.run_setup(scans=True)

    def test_old_reading_command_is_not_a_success(self):
        for old in ("#!/bin/sh\ncat vecchio", ""):  # the second script failed, the old command still answers
            self.adb.replies["cat /etc/canary-lettura/leggi.sh"] = old
            with self.subTest(old=old), self.assertRaises(SystemExit):
                self.run_setup(scans=True)

    def test_unreadable_scan_log_is_refused(self):
        self.adb.replies["scansioni.log"] = "no"
        with self.assertRaises(SystemExit):
            self.run_setup(scans=True)

    def test_malformed_mac_is_refused_before_sudo(self):
        self.adb.replies["ip neigh"] = "192.168.1.20 dev wlan0 lladdr 0:11:22:33:44:5 REACHABLE"
        with self.assertRaises(SystemExit):
            self.run_setup(scans=True)
        self.assertFalse(any("sudo" in text for text in self.adb.shell()))

    def test_mac_parsing(self):
        self.assertEqual(wifi.find_mac(f"lladdr {MAC} REACHABLE"), MAC)
        self.assertIsNone(wifi.find_mac("lladdr 0:11:22:33:44:5 REACHABLE"))
        self.assertIsNone(wifi.find_mac("lladdr 00:11:22:33:44:55:66"))
        self.assertIsNone(wifi.find_mac("nothing here"))

    def test_copy_removes_windows_line_endings(self):
        with tempfile.TemporaryDirectory() as temp:
            source, target = Path(temp, "a.sh"), Path(temp, "b.sh")
            source.write_bytes(b"echo\r\nexit\r\n")
            wifi.copy_unix(source, target)
            self.assertEqual(target.read_bytes(), b"echo\nexit\n")


class StatusTest(Base):
    def setUp(self):
        self.make_fake(**{"systemctl": "active", "leggi.sh": ""})
        self.patch(pannello, "wifi_address", mock.Mock(return_value=None))
        self.read_wifi = mock.Mock(return_value={"state": "ok", "service": "active", "events": []})
        self.patch(pannello, "read_wifi", self.read_wifi)

    def status(self, board):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            wifi.status(board)
        return out.getvalue()

    def test_without_cable_it_says_what_it_cannot_check(self):
        text = self.status({"state": "disconnected", "events": []})
        self.assertIn("non collegato", text)
        self.assertIn("non so, serve il cavo", text)
        self.assertEqual(self.adb.calls, [])  # no adb at all
        self.read_wifi.assert_not_called()

    def test_wifi_answers_when_the_cable_is_missing(self):
        pannello.wifi_address.return_value = "192.168.1.30"
        text = self.status({"state": "disconnected", "events": []})
        self.assertIn("preparata, funziona", text)
        self.assertIn("Honeypot: attivo", text)
        self.read_wifi.assert_called_once()

    def test_old_read_command_is_reported(self):
        self.adb.replies["leggi.sh"] = "#!/bin/sh\nold line"
        text = self.status(dict(BOARD))
        self.assertIn("da aggiornare: lancia collega-wifi.cmd", text)

    def test_current_read_command_is_reported(self):
        self.adb.replies["leggi.sh"] = f"#!/bin/sh\n{pannello.REMOTE}"
        text = self.status(dict(BOARD))
        self.assertIn("Comando di lettura sulla scheda: aggiornato", text)
        self.assertIn("Rilevamento scansioni: attivo", text)


class ImportTest(unittest.TestCase):
    def test_importing_starts_nothing(self):
        with mock.patch.object(pannello, "find_adb", side_effect=AssertionError) as find, \
                mock.patch("subprocess.run") as run:
            importlib.reload(wifi)
        find.assert_not_called()
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
