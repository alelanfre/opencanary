"""Tests for wifi.py. adb is replaced by a fake: no board, no real home folder."""

import builtins
import contextlib
import importlib
import io
import json
import tarfile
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
        self.broken = False  # True: the cable is out, every copy fails

    def __call__(self, *command, **options):
        self.calls.append(command)
        if command[0] == "push":
            if self.broken:
                return mock.Mock(returncode=1, stdout=b"")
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


ESITO = f"cat {wifi.ESITO}"  # the exit code read back from the board
CONF = (Path(wifi.RASPBERRY) / "opencanary.conf").read_text(encoding="utf-8")
PORTS = wifi.migra.ports_of(json.loads(CONF))
TCP_LISTEN = "\n".join(f"LISTEN 0 4096 0.0.0.0:{port} 0.0.0.0:*" for proto, port, _ in PORTS if proto == "tcp")
UDP_LISTEN = "\n".join(f"UNCONN 0 0 0.0.0.0:{port} 0.0.0.0:*" for proto, port, _ in PORTS if proto == "udp")
REPO_FILES = {
    "pyproject.toml": "[project]\n",
    "README.md": "readme\n",
    "LICENSE": "licence\n",
    "MANIFEST.in": "include x\n",
    "raspberry/aggiorna.sh": "#!/bin/bash\r\necho ok\r\n",
    "raspberry/test_scansioni.py": "secret test\n",
    "raspberry/skin/index.html": "<html>\n",
    "raspberry/__pycache__/x.pyc": "cache\n",
    "opencanary/modules.py": "module\n",
    "opencanary/tests/test_a.py": "test\n",
    "bin/tool": "#!/bin/sh\r\nexit 0\r\n",
}


class UpdateTest(Base):
    def setUp(self):
        home = tempfile.TemporaryDirectory()
        self.addCleanup(home.cleanup)
        root = Path(home.name)
        self.repo = root / "repo"
        for name, text in REPO_FILES.items():
            (self.repo / name).parent.mkdir(parents=True, exist_ok=True)
            (self.repo / name).write_bytes(text.encode())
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
        self.patch(wifi, "ROOT", self.repo)
        self.patch(pannello, "read_wifi", mock.Mock(return_value={"state": "ok", "events": []}))
        self.ask = mock.Mock(return_value="s")
        self.patch(builtins, "input", self.ask)
        self.make_fake(**{
            "ip neigh": f"192.168.1.20 dev wlan0 lladdr {MAC} REACHABLE",
            "df -Pm": "5000",
            "tar -xf": "ok",
            "echo ok": "ok",
            "host_key.pub": KEY,
            "cat /etc/canary-lettura/leggi.sh": f"#!/bin/sh\n{pannello.REMOTE}",
            f"cat {wifi.CONF}": CONF,
            "ss -H -ltn": TCP_LISTEN,
            "ss -H -lun": UDP_LISTEN,
            "canary-muro.service": "active",
            "canary-scansioni.service": "active",
            ESITO: "0",
            "systemctl": "active",
        })

    def update(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            wifi.update(self.folder, dict(BOARD))
        return out.getvalue()

    def sudo(self):
        return [text for text in self.adb.shell() if "sudo" in text]

    def test_success_uploads_one_archive_and_confirms(self):
        text = self.update()
        self.assertIn("Fatto", text)
        self.assertEqual(self.sudo(), [
            f"sudo sh -c 'bash {wifi.REMOTE_DIR}/raspberry/aggiorna.sh {MAC}; echo $? > {wifi.ESITO}'"
        ])
        with tarfile.open(fileobj=io.BytesIO(self.adb.pushed["pacchetto.tar"])) as tar:
            names = set(tar.getnames())
            script = tar.extractfile("raspberry/aggiorna.sh").read()
        self.assertEqual(names, {
            "pyproject.toml", "README.md", "LICENSE", "MANIFEST.in",
            "raspberry/aggiorna.sh", "raspberry/skin/index.html",
            "opencanary/modules.py", "bin/tool",
        })
        self.assertNotIn(b"\r", script)
        self.assertEqual(self.adb.pushed["chiave.pub"], (KEY + "\n").encode())
        self.assertNotIn("chiave", self.adb.pushed)  # the private key never leaves this PC

    def test_archive_has_root_owner_and_modes(self):
        self.update()
        with tarfile.open(fileobj=io.BytesIO(self.adb.pushed["pacchetto.tar"])) as tar:
            member = tar.getmember("README.md")
            self.assertEqual((member.uid, member.gid, member.uname), (0, 0, "root"))
            self.assertEqual(member.mode, 0o644)  # plain file: not executable
            self.assertEqual(tar.getmember("raspberry/aggiorna.sh").mode, 0o755)
            self.assertEqual(tar.getmember("bin/tool").mode, 0o755)

    def test_a_module_turned_off_on_purpose_is_not_missing(self):
        self.adb.replies[f"cat {wifi.CONF}"] = json.dumps(dict(json.loads(CONF), **{"winnbt.enabled": False}))
        self.adb.replies["ss -H -ltn"] = TCP_LISTEN.replace("0.0.0.0:139 ", "0.0.0.0:1390 ")
        self.assertIn("Fatto", self.update())

    def test_remote_desktop_not_listening_is_reported(self):
        self.adb.replies["ss -H -ltn"] = TCP_LISTEN.replace("0.0.0.0:3389 ", "0.0.0.0:33890 ")
        try:
            text = self.update()
        except SystemExit as error:
            text = str(error)
        self.assertIn("3389", text)

    def test_plan_is_listed_before_asking(self):
        self.update()
        self.ask.assert_called_once_with("Procedo? (s/n) ")

    def test_refusal_changes_nothing(self):
        self.ask.return_value = "n"
        text = self.update()
        self.assertIn("Annullato", text)
        self.assertEqual(self.sudo(), [])
        self.assertNotIn("pacchetto.tar", self.adb.pushed)

    def test_ctrl_c_changes_nothing(self):
        self.ask.side_effect = KeyboardInterrupt
        self.update()
        self.assertEqual(self.sudo(), [])
        self.assertFalse(any(command[0] == "push" for command in self.adb.calls))

    def test_disk_full_is_refused_before_sudo(self):
        self.adb.replies["df -Pm"] = "100"
        with self.assertRaises(SystemExit) as caught:
            self.update()
        self.assertIn("spazio", str(caught.exception))
        self.assertEqual(self.sudo(), [])

    def test_cable_out_during_copy_is_reported_and_cleaned(self):
        self.adb.broken = True
        with self.assertRaises(SystemExit) as caught:
            self.update()
        self.assertIn("cavo USB", str(caught.exception))
        self.assertEqual(self.sudo(), [])
        self.assertIn(f"rm -rf {wifi.REMOTE_DIR}", self.adb.shell()[-1])  # last thing done

    def test_password_refused_is_reported(self):
        self.adb.replies[ESITO] = ""
        with self.assertRaises(SystemExit) as caught:
            self.update()
        self.assertIn("password", str(caught.exception))

    def test_cable_out_after_sudo_is_not_a_guess(self):
        self.adb.replies[ESITO] = ""
        self.adb.replies["echo ok"] = ""
        with self.assertRaises(SystemExit) as caught:
            self.update()
        self.assertIn("cavo USB", str(caught.exception))
        self.assertIn("--stato", str(caught.exception))

    def test_failed_script_code_is_reported(self):
        self.adb.replies[ESITO] = "1"
        with self.assertRaises(SystemExit) as caught:
            self.update()
        self.assertIn("codice 1", str(caught.exception))

    def test_missing_wall_is_not_a_success(self):
        self.adb.replies["canary-muro.service"] = "inactive"
        with self.assertRaises(SystemExit) as caught:
            self.update()
        self.assertIn("muro", str(caught.exception))

    def test_missing_port_is_named(self):
        self.adb.replies["ss -H -ltn"] = TCP_LISTEN.replace("0.0.0.0:135 ", "0.0.0.0:1350 ")
        with self.assertRaises(SystemExit) as caught:
            self.update()
        self.assertIn("135", str(caught.exception))

    def test_unreadable_wifi_is_not_a_success(self):
        pannello.read_wifi.return_value = {"state": "no-wifi", "events": []}
        with self.assertRaises(SystemExit) as caught:
            self.update()
        self.assertIn("Wi-Fi", str(caught.exception))

    def test_package_skips_tests_and_caches(self):
        names = {path.relative_to(self.repo).as_posix() for path in wifi.package_files()}
        self.assertNotIn("raspberry/test_scansioni.py", names)
        self.assertNotIn("opencanary/tests/test_a.py", names)
        self.assertFalse(any("__pycache__" in name for name in names))


class RollbackTest(Base):
    def setUp(self):
        home = tempfile.TemporaryDirectory()
        self.addCleanup(home.cleanup)
        root = Path(home.name)
        self.folder = root / "folder"
        self.folder.mkdir()
        self.script = root / "aggiorna.sh"
        self.script.write_bytes(b"echo\r\n")
        self.wifi_dir = root / "wifi"
        self.wifi_dir.mkdir()
        self.patch(wifi, "UPDATE", self.script)
        self.patch(pannello, "WIFI_DIR", self.wifi_dir)
        self.patch(builtins, "input", mock.Mock(return_value="s"))
        self.make_fake(**{
            ESITO: "0",
            "echo ok": "ok",
            "systemctl is-active canary": "active",
        })

    def rollback(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            wifi.rollback(self.folder, dict(BOARD))
        return out.getvalue()

    def test_success_goes_back_and_confirms(self):
        text = self.rollback()
        self.assertIn("Fatto", text)
        self.assertEqual(self.adb.pushed["aggiorna.sh"], b"echo\n")
        sudo = [text for text in self.adb.shell() if "sudo" in text]
        self.assertEqual(len(sudo), 1)
        self.assertIn(f"bash {wifi.REMOTE_DIR}/aggiorna.sh --indietro", sudo[0])

    def test_refused_password_is_not_a_success(self):
        self.adb.replies[ESITO] = ""
        with self.assertRaises(SystemExit) as caught:
            self.rollback()
        self.assertIn("password", str(caught.exception))

    def test_honeypot_down_after_rollback_is_not_a_success(self):
        self.adb.replies["systemctl is-active canary"] = "inactive"
        with self.assertRaises(SystemExit):
            self.rollback()

    def test_board_files_are_removed_after_rollback(self):
        self.rollback()
        self.assertIn(f"rm -rf {wifi.REMOTE_DIR}", self.adb.shell()[-1])


class StatusNewTest(Base):
    def setUp(self):
        self.make_fake(**{"systemctl": "active", "leggi.sh": ""})
        self.patch(pannello, "wifi_address", mock.Mock(return_value=None))
        self.patch(pannello, "read_wifi", mock.Mock(return_value={"state": "ok", "service": "active", "events": []}))

    def status(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            wifi.status(dict(BOARD))
        return out.getvalue()

    def test_new_modules_and_wall_are_shown(self):
        self.adb.replies["winrpc_module"] = "/opt/canary/venv/lib/python3.13/site-packages/winrpc_module.py"
        text = self.status()
        self.assertIn("Moduli Windows nuovi installati: si", text)
        self.assertIn("Muro (filtro di rete): attivo", text)

    def test_old_install_is_shown(self):
        text = self.status()
        self.assertIn("Moduli Windows nuovi installati: no", text)


class LauncherTest(unittest.TestCase):
    def test_update_launcher_has_windows_line_endings(self):
        launcher = Path(__file__).with_name("aggiorna-honeypot.cmd").read_bytes()
        self.assertIn(b"--aggiorna", launcher)
        self.assertEqual(launcher.count(b"\n"), launcher.count(b"\r\n"))  # every line ends in CRLF


class SetupCleanupTest(Base):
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
        self.patch(pannello, "read_wifi", mock.Mock(return_value={"state": "ok", "events": []}))
        self.make_fake(**{
            "ip neigh": f"192.168.1.20 dev wlan0 lladdr {MAC} REACHABLE",
            "host_key.pub": KEY,
            "cat /etc/canary-lettura/leggi.sh": f"#!/bin/sh\n{pannello.REMOTE}",
            "systemctl": "inactive",
        })

    def test_temporary_files_are_removed_after_a_failed_check(self):
        with self.assertRaises(SystemExit), contextlib.redirect_stdout(io.StringIO()):
            wifi.setup(self.folder, dict(BOARD), scans=True)
        self.assertIn(f"rm -rf {wifi.REMOTE_DIR}", self.adb.shell()[-1])


if __name__ == "__main__":
    unittest.main()
