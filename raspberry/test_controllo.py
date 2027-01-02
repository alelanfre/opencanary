import os
import shutil
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "controllo.sh")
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


GOOD = dict(canary="active", enabled="enabled", avahi="inactive", ssh="inactive",
            lettura="active", scansioni="active", muro="active",
            ports=[22, 135, 139, 445, 3389, 7680], udp=[137, 5355],
            free="5000", ntp="yes", ttl="128", host="DESKTOP-TEST01")
BROKEN = dict(GOOD, canary="inactive", enabled="disabled", avahi="active", ports=[22, 135, 139, 3389],
              udp=[], free="120", ntp="no", ttl="64", host="raspberrypi", lettura="inactive",
              scansioni=None, muro="inactive")


UNITS = (("canary-lettura", "lettura"), ("canary-scansioni", "scansioni"), ("canary-muro", "muro"))


def write_fakes(folder, s):
    """Fake systemctl, ss, df, timedatectl, sysctl and hostname with the given answers."""
    listed = "".join(f'  "list-unit-files {u}.service --no-legend") echo "{u}.service enabled enabled" ;;\n'
                     for u, k in UNITS if s[k] is not None)
    states = "".join(f'  "is-active {u}") echo {s[k]} ;;\n'
                     for u, k in UNITS if s[k] is not None)
    listen = "".join(f"LISTEN 0 128 0.0.0.0:{p} 0.0.0.0:*\nLISTEN 0 128 [::]:{p} [::]:*\n" for p in s["ports"])
    udp = "".join(f"UNCONN 0 0 0.0.0.0:{p} 0.0.0.0:*\n" for p in s["udp"])
    fakes = {
        "systemctl": (f'case "$*" in\n'
                      f'  "is-active canary") echo {s["canary"]} ;;\n'
                      f'  "is-enabled canary") echo {s["enabled"]} ;;\n'
                      f'  "is-active avahi-daemon") echo {s["avahi"]} ;;\n'
                      f'  "is-active ssh") echo {s["ssh"]} ;;\n'
                      f'{listed}{states}'
                      f'  *) echo inactive ;;\n'
                      f'esac\n'),
        # TCP and UDP answers differ: the script asks with -t or -u
        "ss": (f'case "$*" in\n'
               f"  *u*) cat <<'EOF'\n{udp}EOF\n ;;\n"
               f"  *) cat <<'EOF'\n{listen}EOF\n ;;\n"
               f'esac\n'),
        "df": (f'echo "Filesystem 1M-blocks Used Available Capacity Mounted on"\n'
               f'echo "/dev/root 29000 10000 {s["free"]} 26% /"\n'),
        "timedatectl": f"echo {s['ntp']}\n",
        "sysctl": f"echo {s['ttl']}\n",
        "hostname": f"echo {s['host']}\n",
    }
    for name, body in fakes.items():
        path = os.path.join(folder, name)
        with open(path, "w", newline="\n") as f:
            f.write("#!/bin/sh\n" + body)
        os.chmod(path, 0o755)


@unittest.skipIf(find_bash() is None, "bash non disponibile")
class ControlloTest(unittest.TestCase):
    def run_script(self, answers=None, path_prefix=True):
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder, True)
        if answers is not None:
            write_fakes(folder, answers)
        # Sourced, not run as a child: Git bash puts its own folders first in PATH at startup
        path = 'PATH="$1:$PATH"; . "$2"' if path_prefix else 'PATH="$1"; . "$2"'
        result = subprocess.run([find_bash(), "-c", path, posix(find_bash()), posix(folder), posix(SCRIPT)],
                                capture_output=True, text=True, timeout=60)
        self.assertNotIn("Traceback", result.stderr)
        return result

    def test_tutto_a_posto(self):
        result = self.run_script(GOOD)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("[!!]", result.stdout)
        self.assertEqual(result.stdout.strip().splitlines()[-1], "Tutto a posto")
        self.assertIn("[ok] porta 445 in ascolto", result.stdout)
        self.assertIn("[ok] canary-scansioni attivo", result.stdout)
        self.assertIn("[ok] porta 7680 in ascolto", result.stdout)
        self.assertIn("[ok] porta UDP 137 in ascolto", result.stdout)
        self.assertIn("[ok] porta UDP 5355 in ascolto", result.stdout)
        self.assertIn("[ok] canary-muro attivo", result.stdout)
        self.assertNotIn("DESKTOP-TEST01", result.stdout)

    def test_guasti_e_servizi_non_installati(self):
        result = self.run_script(BROKEN)
        self.assertEqual(result.returncode, 1)
        out = result.stdout
        self.assertIn("[!!] servizio canary non attivo", out)
        self.assertIn("[!!] porta 445 non in ascolto", out)
        self.assertIn("[!!] spazio libero sul disco dei log basso: 120 MB", out)
        self.assertIn("[!!] orologio non sincronizzato", out)
        self.assertIn("[!!] TTL di rete a 64 invece di 128", out)
        self.assertIn("[!!] avahi-daemon attivo", out)
        self.assertIn("[!!] nome della scheda non inizia con DESKTOP-", out)
        self.assertIn("[!!] canary-lettura installato ma non attivo", out)
        self.assertIn("[!!] porta 7680 non in ascolto", out)
        self.assertIn("[!!] porta UDP 137 non in ascolto", out)
        self.assertIn("[!!] porta UDP 5355 non in ascolto", out)
        self.assertIn("[!!] canary-muro installato ma non attivo", out)
        self.assertIn("[--] canary-scansioni: non installato", out)
        self.assertEqual(out.strip().splitlines()[-1], "Problemi trovati: 12")
        self.assertNotIn("raspberrypi", out)

    def test_comandi_mancanti_non_bloccano_lo_script(self):
        # Only an empty folder in PATH: every command is missing, nothing is a [!!]
        result = self.run_script(None, path_prefix=False)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("[!!]", result.stdout)
        self.assertIn("[--] porte in ascolto: non verificabili, manca il comando ss", result.stdout)
        self.assertIn("manca il comando systemctl", result.stdout)
        self.assertNotIn("Tutto a posto", result.stdout)  # nothing was really checked
        self.assertRegex(result.stdout.strip().splitlines()[-1], r"controlli non riusciti: [1-9]")


if __name__ == "__main__":
    unittest.main()
