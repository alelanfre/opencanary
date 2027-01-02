import os
import re
import shutil
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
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


def read(name):
    with open(os.path.join(HERE, name), encoding="utf-8") as f:
        return f.read()


PORTS = """printf '%s\\n' 'winrpc tcp 135' 'winssh tcp 22' 'winnames udp 137' 'windo tcp 7680' 'winnames udp 5355'
"""


def run_bash(script, args, python_body=PORTS):
    """Runs a script with a fake python3 first in PATH. Returns the CompletedProcess."""
    folder = tempfile.mkdtemp()
    try:
        fake = os.path.join(folder, "python3")
        with open(fake, "w", newline="\n") as f:
            f.write("#!/bin/sh\n" + python_body)
        os.chmod(fake, 0o755)
        return subprocess.run(
            [find_bash(), "-c", 'PATH="$1:$PATH"; shift; exec bash "$@"', "bash", posix(folder),
             posix(os.path.join(HERE, script)), *args],
            capture_output=True, text=True, timeout=60)
    finally:
        shutil.rmtree(folder, ignore_errors=True)


@unittest.skipIf(find_bash() is None, "bash non disponibile")
class MuroTest(unittest.TestCase):
    def rules(self):
        result = run_bash("muro.sh", ["--mostra"])
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.splitlines()

    def order(self, lines, *needles):
        found = []
        for needle in needles:
            hits = [i for i, line in enumerate(lines) if needle in line]
            self.assertEqual(len(hits), 1, f"{needle!r} must appear once, found {len(hits)}")
            found.append(hits[0])
        self.assertEqual(found, sorted(found), "rules out of order")

    def test_the_chain_is_after_the_notes_and_accepts_by_default(self):
        lines = self.rules()
        self.assertIn("type filter hook input priority filter + 5; policy accept;", [x.strip() for x in lines])
        self.assertIn("delete table inet canary_muro", [x.strip() for x in lines])

    def test_order_of_the_rules(self):
        self.order(self.rules(),
                   'iifname != "wlan0" accept',
                   "ct state established,related accept",
                   "udp sport 67 udp dport 68 accept",
                   "udp sport 547 udp dport 546 accept",
                   "icmp type echo-request limit rate 10/second burst 20 packets accept",
                   "icmp type echo-request drop",
                   "icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } accept",
                   "icmpv6 type echo-request limit rate",
                   "icmpv6 type echo-request drop",
                   "tcp dport { 22, 135, 7680, 49670 } accept",
                   "udp dport { 137, 5355 } accept",
                   "meta l4proto { tcp, udp } drop")

    def test_the_drop_is_the_last_rule(self):
        lines = [line.strip() for line in self.rules() if line.strip() and not line.strip().startswith(("}", "table", "delete"))]
        self.assertEqual(lines[-1], "meta l4proto { tcp, udp } drop")
        self.assertEqual(lines[-2], "udp dport { 137, 5355 } accept")

    def test_udp_ports_come_from_the_configuration(self):
        text = run_bash("muro.sh", ["--mostra"], "printf '%s\\n' 'winssh tcp 22' 'winnames udp 1137' 'snmp udp 161'\n").stdout
        self.assertIn("udp dport { 161, 1137 } accept", text)
        self.assertIn("tcp dport { 22, 49670 } accept", text)
        text = run_bash("muro.sh", ["--mostra"], "echo 'winssh tcp 22'\n").stdout
        self.assertNotIn("udp dport {", text)  # an empty set does not load
        self.assertIn("meta l4proto { tcp, udp } drop", text)

    def test_rules_never_reset_the_connection(self):
        self.assertNotIn("reject", "\n".join(self.rules()))

    def test_empty_or_broken_configuration_prints_no_rules(self):
        for body in ('echo ""\n', "exit 1\n"):
            result = run_bash("muro.sh", ["--mostra"], python_body=body)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "")

    def test_apply_without_root_changes_nothing(self):
        if os.name == "nt":
            result = run_bash("muro.sh", [])
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("sudo", result.stderr)
            self.assertEqual(result.stdout, "")

    def test_the_script_is_lf_and_parses(self):
        self.assertNotIn("\r", read("muro.sh"))
        result = subprocess.run([find_bash(), "-n", posix(os.path.join(HERE, "muro.sh"))],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_the_unit_runs_the_rules_and_removes_them_on_stop(self):
        text = read("muro.sh")
        self.assertIn("Type=oneshot", text)
        self.assertIn("RemainAfterExit=yes", text)
        self.assertIn("ExecStart=/usr/sbin/nft -f $RULES", text)
        self.assertIn("ExecStop=-/usr/sbin/nft delete table inet canary_muro", text)
        self.assertIn("nft -c -f", text)


@unittest.skipIf(find_bash() is None, "bash non disponibile")
class AccessoWifiTest(unittest.TestCase):
    def test_other_devices_get_silence_not_a_reset(self):
        text = read("accesso-wifi.sh")
        self.assertNotIn("reject", text)
        self.assertIn("tcp dport $PORT drop", text)
        self.assertIn('iifname "wlan0" ether saddr $MAC tcp dport $PORT accept', text)


@unittest.skipIf(find_bash() is None, "bash non disponibile")
class TravestimentoTest(unittest.TestCase):
    def test_syntax_and_line_endings(self):
        self.assertNotIn("\r", read("travestimento.sh"))
        result = subprocess.run([find_bash(), "-n", posix(os.path.join(HERE, "travestimento.sh"))],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_dhcp_class_and_ecn(self):
        text = read("travestimento.sh")
        self.assertIn('ipv4.dhcp-vendor-class-identifier "MSFT 5.0"', text)
        self.assertIn("net.ipv4.tcp_ecn = 0", text)
        self.assertIn("net.ipv4.tcp_ecn=2", text)  # undo: kernel default when nothing was saved
        self.assertIn("[ -f \"$CLASS_SAVED\" ] ||", text)  # saved once

    def test_saved_values_survive_the_way_back_of_an_update(self):
        folders = re.search(r'^DIRS="(.*)"$', read("aggiorna.sh"), re.M)[1].split()
        before = re.search(r"^BEFORE=/(.*)$", read("travestimento.sh"), re.M)[1]
        self.assertFalse([f for f in folders if (before + "/").startswith(f.split(":")[1] + "/")])
        for name in ("ECN_SAVED", "CLASS_SAVED", "CONN_SAVED"):
            self.assertRegex(read("travestimento.sh"), rf"(?m)^{name}=\$BEFORE/")

    def test_clock_drop_in_is_reversible(self):
        text = read("travestimento.sh")
        self.assertIn("NTP=\\nNTP=time.windows.com", text)
        self.assertIn("rm -f \"$NTP_DROP\"", text)


if __name__ == "__main__":
    unittest.main()
