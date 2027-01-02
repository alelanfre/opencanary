import glob
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.append(os.path.dirname(HERE))  # the opencanary package

import migra  # noqa: E402

SCRIPT = os.path.join(HERE, "migra.py")
TEMPLATE = migra.load(migra.TEMPLATE)

# What an honeypot installed before the update looks like (the old default file).
OLD = {
    "device.node_id": "canary-1",
    "ip.ignorelist": [],
    "http.enabled": False,
    "ssh.enabled": True,
    "ssh.port": 22,
    "ssh.version": "SSH-2.0-OpenSSH_for_Windows_9.5",
    "ssh.key_path": "/var/lib/canary",
    "winrdp.enabled": True,
    "winrdp.port": 3389,
    "tcpbanner.enabled": True,
    "tcpbanner_1.enabled": True,
    "tcpbanner_1.port": 135,
    "tcpbanner_2.enabled": True,
    "tcpbanner_2.port": 139,
    "winsmb.enabled": True,
    "winsmb.port": 445,
    "portscan.enabled": False,
    "logger": {"class": "PyLogger"},
}


def run_cli(*args):
    return subprocess.run([sys.executable, SCRIPT, *args], capture_output=True, text=True, timeout=60)


class MigrateTest(unittest.TestCase):
    def migrated(self, conf):
        return migra.migrate(conf, TEMPLATE)

    def test_old_default_moves_to_new_modules(self):
        new, changes = self.migrated(OLD)
        self.assertEqual(new["winssh.enabled"], True)
        self.assertEqual(new["winssh.port"], 22)
        self.assertEqual(new["winssh.version"], "SSH-2.0-OpenSSH_for_Windows_9.5")
        self.assertEqual(new["winssh.key_path"], "/var/lib/canary")
        self.assertEqual((new["winrpc.enabled"], new["winrpc.port"]), (True, 135))
        self.assertEqual((new["winnbt.enabled"], new["winnbt.port"]), (True, 139))
        self.assertEqual((new["windo.enabled"], new["windo.port"]), (True, 7680))
        self.assertEqual((new["winnames.nbns_port"], new["winnames.llmnr_port"]), (137, 5355))
        for old in ("ssh.enabled", "tcpbanner_1.enabled", "tcpbanner_2.enabled", "tcpbanner.enabled"):
            self.assertIs(new[old], False, old)
        self.assertIs(new["winsmb.enabled"], True)
        self.assertIs(new["winrdp.enabled"], True)
        self.assertIn("ssh spento: al suo posto c'e' il modulo nuovo", changes)

    def test_user_choices_are_kept(self):
        conf = dict(OLD, **{"tcpbanner_1.port": 1350, "ssh.port": 2200, "ssh.version": "SSH-2.0-Mio"})
        new, _ = self.migrated(conf)
        self.assertEqual(new["winrpc.port"], 1350)
        self.assertEqual(new["winssh.port"], 2200)
        self.assertEqual(new["winssh.version"], "SSH-2.0-Mio")

    def test_modules_the_user_turned_off_stay_off(self):
        conf = dict(OLD, **{"ssh.enabled": False, "tcpbanner_2.enabled": False})
        new, _ = self.migrated(conf)
        self.assertIs(new["winssh.enabled"], False)
        self.assertIs(new["winnbt.enabled"], False)
        self.assertIs(new["winrpc.enabled"], True)

    def test_banner_off_when_generic_module_off(self):
        conf = dict(OLD, **{"tcpbanner.enabled": False})
        new, _ = self.migrated(conf)
        self.assertIs(new["winrpc.enabled"], False)
        self.assertIs(new["winnbt.enabled"], False)

    def test_first_windows_configuration_gets_the_new_remote_desktop_and_sharing(self):
        conf = {k: v for k, v in OLD.items() if not k.startswith(("winrdp", "winsmb"))}
        conf.update({"rdp.enabled": True, "rdp.port": 3389, "tcpbanner_3.enabled": True, "tcpbanner_3.port": 445})
        new, _ = self.migrated(conf)
        self.assertEqual((new["winrdp.enabled"], new["winrdp.port"]), (True, 3389))
        self.assertEqual((new["winsmb.enabled"], new["winsmb.port"]), (True, 445))
        for old in ("rdp.enabled", "tcpbanner_3.enabled", "tcpbanner.enabled"):
            self.assertIs(new[old], False, old)
        self.assertEqual(self.migrated(new), (new, []))
        self.assertIs(self.migrated(dict(conf, **{"rdp.enabled": False}))[0]["winrdp.enabled"], False)

    def test_a_banner_on_another_port_is_left_alone(self):
        for conf in (OLD, {k: v for k, v in OLD.items() if not k.startswith("winsmb")}):
            new, _ = self.migrated(dict(conf, **{"tcpbanner_3.enabled": True, "tcpbanner_3.port": 8080}))
            self.assertIs(new["tcpbanner_3.enabled"], True)
            self.assertIs(new["tcpbanner.enabled"], True)
            self.assertEqual((new["winsmb.enabled"], new["winsmb.port"]), (True, 445))

    def test_banners_do_not_serve_ports_when_the_generic_module_is_off(self):
        conf = dict(OLD, **{"tcpbanner.enabled": False})
        before = {(proto, port) for proto, port, _ in migra.ports_of(conf)}
        after = {(proto, port) for proto, port, _ in migra.ports_of(self.migrated(conf)[0])}
        self.assertEqual(before, {("tcp", 22), ("tcp", 445), ("tcp", 3389)})
        self.assertLessEqual(before, after)  # or aggiorna.sh would go back

    def test_second_run_changes_nothing(self):
        # Regression guard: after run 1 ssh.enabled is false; run 2 must not turn winssh off.
        first, _ = self.migrated(OLD)
        second, changes = self.migrated(first)
        self.assertEqual(second, first)
        self.assertEqual(changes, [])
        self.assertIs(second["winssh.enabled"], True)

    def test_template_needs_no_change(self):
        new, changes = self.migrated(dict(TEMPLATE))
        self.assertEqual(changes, [])
        self.assertEqual(new, TEMPLATE)

    def test_new_module_collision_turns_the_new_one_off(self):
        conf = dict(OLD, **{"winrpc.port": 445})
        new, changes = self.migrated(conf)
        self.assertIs(new["winrpc.enabled"], False)
        self.assertTrue(any(c.startswith("winrpc spento") for c in changes))

    def test_two_old_modules_on_one_port_refused(self):
        conf = dict(OLD, **{"winrdp.port": 445})
        with self.assertRaises(migra.ConfigError) as ctx:
            self.migrated(conf)
        self.assertIn("stessa porta", str(ctx.exception))

    def test_tcp_and_udp_same_number_is_not_a_clash(self):
        # http on TCP 5355 does not clash with winnames on UDP 5355
        conf = dict(OLD, **{"http.enabled": True, "http.port": 5355})
        new, _ = self.migrated(conf)
        self.assertIs(new["winnames.enabled"], True)

    def test_udp_clash_turns_winnames_off(self):
        # llmnr is a UDP module: its UDP 5355 clashes with winnames
        conf = dict(OLD, **{"llmnr.enabled": True, "llmnr.port": 5355})
        new, changes = self.migrated(conf)
        self.assertIs(new["winnames.enabled"], False)
        self.assertTrue(any(c.startswith("winnames spento") for c in changes))

    def test_opencanary_accepts_every_result(self):
        # Its own check counts the ports of modules that are off, too: the first real update failed on this.
        try:
            from opencanary.config import Config
        except ImportError as e:
            self.skipTest(str(e))
        first = {k: v for k, v in OLD.items() if not k.startswith(("winrdp", "winsmb"))}
        first.update({"rdp.enabled": True, "rdp.port": 3389, "tcpbanner_3.enabled": True, "tcpbanner_3.port": 445})
        cases = [OLD, first, TEMPLATE, dict(OLD, **{"ssh.enabled": False}), dict(OLD, **{"tcpbanner.enabled": False}),
                 dict(OLD, **{"winrpc.port": 445}), dict(OLD, **{"tcpbanner_3.enabled": False, "tcpbanner_3.port": 445})]
        for conf in cases:
            new, _ = self.migrated(conf)
            box = Config.__new__(Config)
            box._Config__config = dict(new)
            self.assertEqual([str(e) for e in box.checkValues()], [])
            self.assertEqual(self.migrated(new), (new, []))

    def test_two_modules_on_with_one_port_number_are_refused(self):
        # http on TCP and sip on UDP could live together, but OpenCanary refuses them.
        with self.assertRaises(migra.ConfigError):
            self.migrated(dict(OLD, **{"http.enabled": True, "http.port": 5060, "sip.enabled": True, "sip.port": 5060}))

    def test_input_not_modified(self):
        before = json.dumps(OLD, sort_keys=True)
        self.migrated(OLD)
        self.assertEqual(json.dumps(OLD, sort_keys=True), before)


class CheckTest(unittest.TestCase):
    def test_bad_shapes_refused(self):
        for bad in ([1, 2], "testo", 5):
            with self.assertRaises(migra.ConfigError):
                migra.check(bad)

    def test_bad_values_refused(self):
        for bad in ({"ssh.enabled": "si"}, {"ssh.port": "22"}, {"ssh.port": True},
                    {"ssh.port": 0}, {"ssh.port": 70000}):
            with self.assertRaises(migra.ConfigError, msg=str(bad)):
                migra.check(bad)


class CliTest(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.folder, True)
        self.conf = os.path.join(self.folder, "opencanary.conf")

    def write(self, text):
        with open(self.conf, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)

    def read_bytes(self):
        with open(self.conf, "rb") as f:
            return f.read()

    def backups(self):
        return glob.glob(self.conf + ".*.bak")

    def test_migrates_writes_backup_and_is_repeatable(self):
        self.write(json.dumps(OLD, indent=4))
        first = run_cli(self.conf)
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(len(self.backups()), 1)
        with open(self.backups()[0], encoding="utf-8") as f:
            self.assertEqual(json.load(f), OLD)
        migrated = self.read_bytes()
        second = run_cli(self.conf)
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertIn("gia' aggiornata", second.stdout)
        self.assertEqual(self.read_bytes(), migrated)
        self.assertEqual(len(self.backups()), 1)  # no new copy when nothing changed
        self.assertIs(json.loads(migrated)["winssh.enabled"], True)

    def test_refuses_unreadable_file_and_leaves_it_alone(self):
        for text in ("{ non e' json", "[1, 2, 3]", json.dumps(dict(OLD, **{"ssh.port": "22"}))):
            self.write(text)
            result = run_cli(self.conf)
            self.assertEqual(result.returncode, 1, text)
            self.assertIn("non e' stato toccato", result.stderr)
            self.assertEqual(self.read_bytes(), text.encode("utf-8"))
            self.assertEqual(self.backups(), [])

    def test_refuses_clash_and_leaves_it_alone(self):
        # two modules the user keeps on: winsmb and winrdp on the same TCP port
        text = json.dumps(dict(OLD, **{"winsmb.port": 3389}))
        self.write(text)
        result = run_cli(self.conf)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(self.read_bytes(), text.encode("utf-8"))

    def test_mostra_prints_and_changes_nothing(self):
        text = json.dumps(OLD, indent=4)
        self.write(text)
        result = run_cli("--mostra", self.conf)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIs(json.loads(result.stdout)["winrpc.enabled"], True)
        self.assertEqual(self.read_bytes(), text.encode("utf-8"))
        self.assertEqual(self.backups(), [])

    def test_porte_lists_ports_of_the_file_as_it_is(self):
        self.write(json.dumps(OLD, indent=4))
        result = run_cli("--porte", self.conf)
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = set(result.stdout.split("\n"))
        self.assertIn("ssh tcp 22", lines)
        self.assertIn("tcpbanner_1 tcp 135", lines)
        self.assertIn("winsmb tcp 445", lines)
        self.assertNotIn("winssh tcp 22", lines)

    def test_missing_file_refused(self):
        result = run_cli(os.path.join(self.folder, "non-c-e.conf"))
        self.assertEqual(result.returncode, 1)
        self.assertIn("non leggibile", result.stderr)

    def test_bad_arguments(self):
        self.assertEqual(run_cli().returncode, 2)


class PacchettoTest(unittest.TestCase):
    """The new modules must be in the package, or the board ships without them."""

    PYPROJECT = os.path.join(HERE, "winsmb", "pyproject.toml")

    def load_toml(self):
        try:
            import tomllib
        except ImportError:  # Python older than 3.11
            self.skipTest("tomllib non disponibile")
        with open(self.PYPROJECT, "rb") as f:
            return tomllib.load(f)

    def test_every_py_module_exists(self):
        data = self.load_toml()
        for name in data["tool"]["setuptools"]["py-modules"]:
            self.assertTrue(os.path.exists(os.path.join(HERE, "winsmb", name + ".py")), name)

    def test_every_entry_point_class_exists_in_its_module(self):
        data = self.load_toml()
        entries = data["project"]["entry-points"]["canary.usermodule"]
        for name, target in entries.items():
            module, cls = target.split(":")
            self.assertIn(module, data["tool"]["setuptools"]["py-modules"], name)
            with open(os.path.join(HERE, "winsmb", module + ".py"), encoding="utf-8") as f:
                self.assertRegex(f.read(), r"(?m)^class %s\(" % re.escape(cls), name)

    def test_new_modules_in_the_template(self):
        for key in ("winssh.enabled", "winrpc.port", "winnbt.port", "windo.port",
                    "winnames.nbns_port", "winnames.llmnr_port"):
            self.assertIn(key, TEMPLATE)
        self.assertIs(TEMPLATE["ssh.enabled"], False)
        self.assertIs(TEMPLATE["tcpbanner_1.enabled"], False)
        self.assertIs(TEMPLATE["tcpbanner_2.enabled"], False)


if __name__ == "__main__":
    unittest.main()
