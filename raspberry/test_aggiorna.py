import glob
import json
import os
import shutil
import subprocess
import sys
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


OLD_CONF = {
    "device.node_id": "canary-1",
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
}

# Fake commands: they log their calls to $LOG and answer from environment variables.
FAKES = {
    "id": 'echo "${FAKE_UID:-0}"\n',
    "python3": 'exec "PYTHON" "$@"\n',
    "df": ('echo "Filesystem 1M-blocks Used Available Capacity Mounted on"\n'
           'echo "/dev/root 29000 10000 ${FAKE_FREE:-5000} 26% /"\n'),
    "nft": 'echo "nft $*" >> "$LOG"\n',
    "ss": ('case "$*" in *u*) list="$FAKE_UDP";; *) list="$FAKE_TCP";; esac\n'
           'port=$(printf \'%s\' "$*" | sed -n \'s/.*sport = :\\([0-9]*\\).*/\\1/p\')\n'
           'for p in $list; do\n'
           '  if [ -z "$port" ] || [ "$p" = "$port" ]; then echo "LISTEN 0 128 0.0.0.0:$p 0.0.0.0:*"; fi\n'
           'done\n'),
    "systemctl": ('echo "systemctl $*" >> "$LOG"\n'
                  'u=$(echo "$2" | sed \'s/\\.service$//\')\n'
                  'case "$1" in\n'
                  '  is-active) case " $FAKE_ACTIVE " in *" $u "*) echo active;; *) echo inactive; exit 3;; esac ;;\n'
                  '  is-enabled) if [ -e "$CANARY_ROOT/etc/systemd/system/$u.service" ]; then echo enabled;'
                  ' else echo disabled; exit 1; fi ;;\n'
                  'esac\n'
                  'exit 0\n'),
}

# Stand-ins for the scripts of the other areas. Each writes the unit it would install, then may fail.
STUBS = {
    "install.sh": ('echo "install $*" >> "$LOG"\n'
                   '[ "$FAIL_AT" = install ] && exit 1\n'
                   'echo new > "$CANARY_ROOT/opt/canary/version"\n'
                   'python3 "$APP/migra.py" "$CANARY_ROOT/etc/opencanaryd/opencanary.conf" || exit 1\n'),
    "scansioni.sh": ('echo "scansioni $*" >> "$LOG"\n'
                     'echo "[Unit]" > "$CANARY_ROOT/etc/systemd/system/canary-scansioni.service"\n'
                     '[ "$FAIL_AT" = scansioni ] && exit 1\n'),
    "muro.sh": ('echo "muro $*" >> "$LOG"\n'
                'echo "[Unit]" > "$CANARY_ROOT/etc/systemd/system/canary-muro.service"\n'
                '[ "$FAIL_AT" = muro ] && exit 1\n'),
    "accesso-wifi.sh": ('echo "wifi $*" >> "$LOG"\n'
                        '[ "$FAIL_AT" = wifi ] && exit 1\n'),
}

MAC = "00:11:22:33:44:55"


class AggiornaTest(unittest.TestCase):
    def setUp(self):
        if find_bash() is None:
            self.skipTest("bash non disponibile")
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.app = os.path.join(self.tmp, "app")
        self.bin = os.path.join(self.tmp, "bin")
        self.root = os.path.join(self.tmp, "root")
        self.log = os.path.join(self.tmp, "log.txt")
        for folder in (self.app, self.bin, os.path.join(self.root, "opt", "canary"),
                       os.path.join(self.root, "etc", "opencanaryd"),
                       os.path.join(self.root, "etc", "systemd", "system")):
            os.makedirs(folder)
        for name in ("aggiorna.sh", "migra.py", "opencanary.conf"):
            shutil.copy(os.path.join(HERE, name), self.app)
        for name, body in STUBS.items():
            self.write(os.path.join(self.app, name), "#!/bin/sh\n" + body + "exit 0\n")
        for name, body in FAKES.items():
            body = body.replace("PYTHON", posix(sys.executable))
            self.write(os.path.join(self.bin, name), "#!/bin/sh\n" + body)
        self.write(os.path.join(self.root, "opt", "canary", "version"), "old\n")
        self.conf = os.path.join(self.root, "etc", "opencanaryd", "opencanary.conf")
        self.old_text = json.dumps(OLD_CONF, indent=4)
        self.write(self.conf, self.old_text)
        self.write(os.path.join(self.root, "etc", "systemd", "system", "canary.service"), "old unit\n")
        self.backups = os.path.join(self.root, "var", "backups", "canary")
        self.env = dict(
            os.environ,
            PATH=posix(self.bin) + ":" + os.environ.get("PATH", ""),
            CANARY_ROOT=posix(self.root), APP=posix(self.app), LOG=posix(self.log),
            FAKE_TCP="22 135 139 445 3389 7680", FAKE_UDP="137 5355", FAKE_FREE="5000",
            FAKE_ACTIVE="canary", FAIL_AT="", FAKE_UID="0",
        )

    def write(self, path, text):
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        os.chmod(path, 0o755)

    def read(self, path):
        with open(path, encoding="utf-8") as f:
            return f.read()

    def exists(self, *parts):
        return os.path.exists(os.path.join(self.root, *parts))

    def calls(self):
        return self.read(self.log).splitlines() if os.path.exists(self.log) else []

    def run_script(self, *args, **env):
        e = dict(self.env, **env)
        # Sourced, not run as a child: Git bash puts its own folders first in PATH at startup
        cmd = 'PATH="$1:$PATH"; script="$2"; shift 2; . "$script"'
        return subprocess.run([find_bash(), "-c", cmd, "x", posix(self.bin),
                               posix(os.path.join(self.app, "aggiorna.sh")), *args],
                              env=e, capture_output=True, text=True, timeout=120)

    def complete_backups(self):
        if not os.path.isdir(self.backups):
            return []
        return sorted(n for n in os.listdir(self.backups) if len(n) == 15 and n[8] == "-")

    def test_disguise_is_refreshed_only_if_already_on_and_never_undoes_the_update(self):
        self.write(os.path.join(self.app, "travestimento.sh"), '#!/bin/sh\necho "travestimento" >> "$LOG"\nexit 1\n')
        self.assertEqual(self.run_script().returncode, 0)
        self.assertNotIn("travestimento", self.calls())
        self.write(os.path.join(self.root, "etc", "opencanaryd", "name"), "PC-DI-PROVA\n")
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("travestimento", self.calls())
        self.assertIn("travestimento non aggiornato", result.stderr)

    def assert_restored(self, result):
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Versione di prima ripristinata.", result.stdout)
        self.assertEqual(self.read(os.path.join(self.root, "opt", "canary", "version")), "old\n")
        self.assertEqual(self.read(self.conf), self.old_text)
        self.assertFalse(self.exists("etc", "systemd", "system", "canary-scansioni.service"))
        self.assertFalse(self.exists("etc", "systemd", "system", "canary-muro.service"))
        self.assertTrue(self.exists("etc", "systemd", "system", "canary.service"))
        self.assertEqual(self.read(os.path.join(self.root, "etc", "systemd", "system", "canary.service")),
                         "old unit\n")

    def test_aggiornamento_riuscito(self):
        result = self.run_script(MAC)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Fatto: la scheda e' aggiornata", result.stdout)
        self.assertIn("Porte controllate: tutte quelle finte rispondono.", result.stdout)
        calls = self.calls()
        self.assertEqual([c.split()[0] for c in calls if c.startswith(("install", "scansioni", "muro", "wifi"))],
                         ["install", "scansioni", "muro", "wifi"])
        self.assertIn(f"wifi {MAC}", calls)
        migrated = json.loads(self.read(self.conf))
        self.assertIs(migrated["winssh.enabled"], True)
        self.assertIs(migrated["ssh.enabled"], False)
        self.assertEqual(len(self.complete_backups()), 1)
        self.assertEqual(self.read(os.path.join(self.root, "opt", "canary", "version")), "new\n")

    def test_senza_mac_salta_la_lettura_wifi(self):
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse(any(c.startswith("wifi") for c in self.calls()))
        self.assertIn("lettura via Wi-Fi non toccata", result.stdout)

    def test_errore_in_install_torna_indietro(self):
        result = self.run_script(MAC, FAIL_AT="install")
        self.assert_restored(result)

    def test_errore_in_scansioni_torna_indietro_e_toglie_l_unita(self):
        result = self.run_script(MAC, FAIL_AT="scansioni")
        self.assert_restored(result)
        self.assertIn("systemctl disable --now canary-scansioni.service", self.calls())
        self.assertIn("nft delete table inet canary_scansioni", self.calls())

    def test_errore_in_muro_torna_indietro_e_toglie_l_unita(self):
        result = self.run_script(MAC, FAIL_AT="muro")
        self.assert_restored(result)
        self.assertIn("systemctl disable --now canary-muro.service", self.calls())

    def test_errore_in_accesso_wifi_torna_indietro(self):
        result = self.run_script(MAC, FAIL_AT="wifi")
        self.assert_restored(result)

    def test_porta_finta_spenta_dopo_l_aggiornamento_torna_indietro(self):
        result = self.run_script(MAC, FAKE_TCP="22 135 139 445 3389")  # 7680 does not answer
        self.assert_restored(result)
        self.assertIn("porta 7680", result.stderr)

    def test_porta_vecchia_spenta_torna_indietro(self):
        result = self.run_script(MAC, FAKE_TCP="22 135 139 3389 7680")  # winsmb 445 served before, silent now
        self.assert_restored(result)
        self.assertIn("winsmb (porta 445 tcp) non risponde", result.stderr)

    def test_udp_nuova_spenta_e_solo_un_avviso(self):
        result = self.run_script(MAC, FAKE_UDP="137")  # 5355 new, does not answer
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Attenzione: winnames (UDP 5355)", result.stdout)

    def test_poco_spazio_non_cambia_niente(self):
        result = self.run_script(MAC, FAKE_FREE="599")
        self.assertEqual(result.returncode, 1)
        self.assertIn("spazio libero insufficiente", result.stderr)
        self.assertEqual(self.calls(), [])
        self.assertEqual(self.read(self.conf), self.old_text)

    def test_indirizzo_mac_non_valido(self):
        result = self.run_script("00:11:22")
        self.assertEqual(result.returncode, 1)
        self.assertIn("indirizzo della scheda", result.stderr)
        self.assertEqual(self.calls(), [])

    def test_configurazione_illeggibile_non_cambia_niente(self):
        self.write(self.conf, "{ non e' json")
        result = self.run_script(MAC)
        self.assertEqual(result.returncode, 1)
        self.assertIn("configurazione non leggibile", result.stderr)
        self.assertFalse(any(c.startswith("install") for c in self.calls()))
        self.assertEqual(self.read(self.conf), "{ non e' json")
        self.assertEqual(self.complete_backups(), [])
        self.assertEqual(glob.glob(os.path.join(self.backups, ".parziale-*")), [])

    def test_senza_root(self):
        result = self.run_script(MAC, FAKE_UID="1")
        self.assertEqual(result.returncode, 1)
        self.assertIn("sudo", result.stderr)
        self.assertEqual(self.calls(), [])

    def test_aggiornamento_gia_in_corso(self):
        os.makedirs(os.path.join(self.root, "run", "canary-aggiorna.lock"))
        result = self.run_script(MAC)
        self.assertEqual(result.returncode, 1)
        self.assertIn("gia' in corso", result.stderr)
        self.assertTrue(self.exists("run", "canary-aggiorna.lock"))  # not ours: kept

    def test_manca_uno_script_non_cambia_niente(self):
        os.remove(os.path.join(self.app, "muro.sh"))
        result = self.run_script(MAC)
        self.assertEqual(result.returncode, 1)
        self.assertIn("manca muro.sh", result.stderr)
        self.assertEqual(self.calls(), [])

    def test_tiene_solo_le_ultime_due_copie(self):
        for name in ("20250101-000001", "20250101-000002", "20250101-000003"):
            os.makedirs(os.path.join(self.backups, name))
        result = self.run_script(MAC)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        kept = self.complete_backups()
        self.assertEqual(len(kept), 2)
        self.assertNotIn("20250101-000001", kept)
        self.assertIn("20250101-000003", kept)

    def test_indietro_riporta_alla_copia(self):
        self.assertEqual(self.run_script(MAC).returncode, 0)
        result = self.run_script("--indietro")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Versione di prima ripristinata.", result.stdout)
        self.assertEqual(self.read(self.conf), self.old_text)
        self.assertEqual(self.read(os.path.join(self.root, "opt", "canary", "version")), "old\n")
        self.assertFalse(self.exists("etc", "systemd", "system", "canary-scansioni.service"))
        self.assertFalse(self.exists("etc", "systemd", "system", "canary-muro.service"))

    def test_indietro_senza_copie(self):
        result = self.run_script("--indietro")
        self.assertEqual(result.returncode, 1)
        self.assertIn("nessuna copia", result.stderr)

    def test_argomenti_in_piu(self):
        result = self.run_script(MAC, "altro")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(self.calls(), [])


if __name__ == "__main__":
    unittest.main()
