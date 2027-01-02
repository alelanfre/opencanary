"""Lets this PC read the honeypot log over Wi-Fi: one setup, with the USB cable.

Usage: python pannello/wifi.py                 (set up)
       python pannello/wifi.py --scansioni     (set up, and also record port scans: one password)
       python pannello/wifi.py --aggiorna      (update the board with this PC's files: one password)
       python pannello/wifi.py --indietro      (go back to the version before the last update)
       python pannello/wifi.py --undo          (remove, on the board and here)
       python pannello/wifi.py --stato         (look at the board, no password)
The board asks for its sudo password in this window: nothing here reads or stores it.
"""

import io
import json
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

import pannello

ROOT = Path(__file__).resolve().parent.parent
RASPBERRY = ROOT / "raspberry"
sys.path.insert(0, str(RASPBERRY))
import migra  # noqa: E402  (the same port list that the board uses)

SETUP = RASPBERRY / "accesso-wifi.sh"
UPDATE = RASPBERRY / "aggiorna.sh"
SCANS = [RASPBERRY / "scansioni.sh", RASPBERRY / "scansioni.py"]
PACKAGE = ["pyproject.toml", "README.md", "LICENSE", "MANIFEST.in", "bin", "opencanary", "raspberry"]
REMOTE_DIR = "/home/arduino/.canary-wifi"
ESITO = f"{REMOTE_DIR}/esito"  # exit code of the last command run as root
READER_DIR = "/etc/canary-lettura"
SCAN_DIR = "/var/log/canary-scansioni"
SCAN_LOG = f"{SCAN_DIR}/scansioni.log"
ROOM_MB = 600  # free space the board needs before an update
CONF = "/etc/opencanaryd/opencanary.conf"
PASSWORD_HINT = "La scheda chiede la sua password: mentre scrivi non compare nulla, e' normale.\n"


def fail(text):
    sys.exit(f"\nErrore: {text}")


def adb(*command, **options):
    return subprocess.run([ADB, "-s", SERIAL, *command], **options)


def ask(command):
    run = adb("shell", command, capture_output=True, timeout=20)
    return run.stdout.decode("utf-8", "replace").replace("\r", "").strip()


def send(local, remote, what):
    if adb("push", str(local), remote, capture_output=True).returncode:
        fail(f"non riesco a copiare {what} sulla scheda: controlla il cavo USB e riprova.")


def push(folder):
    ask(f"rm -rf {REMOTE_DIR}; mkdir -m 700 {REMOTE_DIR}")
    for path in folder.iterdir():
        send(path, f"{REMOTE_DIR}/{path.name}", "i file")


def clean_board():
    """Remove our temporary folder on the board; also after an error."""
    try:
        ask(f"rm -rf {REMOTE_DIR}")
    except subprocess.TimeoutExpired:
        pass  # the cable is gone: nothing more to do here


def run_root(command):
    """Run a command as root on the board. Returns its exit code, or None if it never started."""
    print("\n" + PASSWORD_HINT)
    adb("shell", "-t", f"sudo sh -c '{command}; echo $? > {ESITO}'")
    code = ask(f"cat {ESITO} 2>/dev/null")
    if code.isdigit():
        return int(code)
    if ask("echo ok") != "ok":
        fail("il cavo USB si e' staccato: non so se l'operazione e' riuscita. Ricollega il cavo e lancia --stato.")
    return None  # the password was refused, or the command was cancelled


def run_setup(argument, scans=False):
    print("\n" + PASSWORD_HINT)
    if scans:
        # One sudo call for both: the second script runs only if the first one worked.
        script = f"bash {REMOTE_DIR}/scansioni.sh && bash {REMOTE_DIR}/accesso-wifi.sh {argument}"
        adb("shell", "-t", f"sudo sh -c '{script}'")
    else:
        adb("shell", "-t", f"sudo bash {REMOTE_DIR}/accesso-wifi.sh {argument}")
    ask(f"rm -rf {REMOTE_DIR}")


def copy_unix(source, target):
    """Bash does not accept Windows line endings, which git may add."""
    target.write_bytes(unix_bytes(source))


def unix_bytes(source):
    """The file as Linux wants it: Windows line endings removed, except in .cmd files and binaries."""
    data = source.read_bytes()
    if source.suffix.lower() in (".cmd", ".bat") or b"\0" in data:
        return data
    return data.replace(b"\r\n", b"\n")


def undo(folder):
    copy_unix(SETUP, folder / SETUP.name)
    push(folder)
    run_setup("--undo")
    # An empty answer means that the board is gone, not that the access is.
    if ask("[ -d /etc/canary-lettura ] || echo tolto") != "tolto":
        fail("la scheda non conferma di aver tolto l'accesso. Controlla il cavo e riprova.")
    shutil.rmtree(pannello.WIFI_DIR, ignore_errors=True)
    print("\nAccesso Wi-Fi tolto. Il pannello legge di nuovo solo via USB.")


def find_mac(text):
    """The address of a network card, or None if the text has no valid one."""
    found = re.search(r"lladdr ((?:[0-9a-f]{2}:){5}[0-9a-f]{2})(?![0-9a-f:])", text)
    return found[1] if found else None


def board_mac(board):
    """The network card of this PC, as the board sees it. Fails if the board cannot see it."""
    ip, pc = board["ip"], board["pc"]
    if not ip or not pc:
        fail("la scheda non e' collegata al Wi-Fi.")
    # The address of the network card, as the board itself sees it.
    seen = ask(f"ping -c 1 -W 2 {pc} >/dev/null; ip neigh show {pc} dev wlan0")
    mac = find_mac(seen)
    if not mac:
        fail("la scheda non vede questo PC in rete: devono usare lo stesso Wi-Fi.")
    return mac


def reader_state():
    """The reading command on the board: 'aggiornato', 'vecchio', or None if there is none."""
    current = ask(f"cat {READER_DIR}/leggi.sh 2>/dev/null")
    if not current:
        return None
    return "aggiornato" if current == f"#!/bin/sh\n{pannello.REMOTE}".strip() else "vecchio"


def check_scans():
    """Without a password: the detection service runs and its log can be read."""
    if ask("systemctl is-active canary-scansioni.service") != "active":
        fail("il rilevamento delle scansioni non e' partito sulla scheda. Leggi i messaggi qui sopra e riprova.")
    # No log yet is fine, as long as its folder can be read.
    readable = ask(
        f"if [ -r {SCAN_LOG} ]; then echo si; elif [ -e {SCAN_LOG} ]; then echo no;"
        f" elif [ -r {SCAN_DIR} ]; then echo si; else echo no; fi"
    )
    if readable != "si":
        fail("il registro delle scansioni non si legge. Controlla la cartella /var/log/canary-scansioni sulla scheda.")


def make_key():
    """The key this PC uses to read over Wi-Fi: made once, then kept."""
    pannello.WIFI_DIR.mkdir(parents=True, exist_ok=True)
    key = pannello.WIFI_DIR / "chiave"
    if not key.exists():
        # A neutral comment: the default one is the name of the user and of the PC.
        keygen = str(Path(pannello.SSH).with_name("ssh-keygen.exe"))
        subprocess.run([keygen, "-q", "-t", "ed25519", "-N", "", "-C", "canary", "-f", str(key)], check=True)
    return key


def trust_board(ip):
    """Save the board's address and its key, read over the cable. False if the board is not ready."""
    host = ask("cat /etc/canary-lettura/host_key.pub")
    if not re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/=]+ canary", host):
        return False
    pannello.WIFI_DIR.mkdir(parents=True, exist_ok=True)
    (pannello.WIFI_DIR / "known_hosts").write_text(f"{pannello.WIFI_ALIAS} {host}\n", encoding="ascii")
    pannello.save_wifi(ip)
    return True


def setup(folder, board, scans=False):
    if not Path(pannello.SSH).is_file():
        fail("manca il Client OpenSSH di Windows (Impostazioni, Sistema, Funzionalita' facoltative).")
    ip = board["ip"]
    mac = board_mac(board)
    key = make_key()
    copy_unix(SETUP, folder / SETUP.name)
    if scans:
        for path in SCANS:
            copy_unix(path, folder / path.name)
    copy_unix(key.with_name("chiave.pub"), folder / "chiave.pub")
    (folder / "leggi.sh").write_bytes(f"#!/bin/sh\n{pannello.REMOTE}\n".encode())
    try:
        push(folder)
        run_setup(mac, scans)
        # An old command from an earlier setup still answers: only this tells that the new one is there.
        if reader_state() != "aggiornato":
            fail("la preparazione sulla scheda non e' finita. Leggi i messaggi qui sopra e riprova.")
        # Read over the cable, so the first Wi-Fi connection already knows the real board.
        if not trust_board(ip):
            fail("la scheda non ha completato la preparazione. Rileggi i messaggi qui sopra e riprova.")
        result = pannello.read_wifi()
        if result["state"] != "ok":
            fail("la scheda e' pronta, ma la lettura via Wi-Fi non riesce. Controlla che PC e scheda usino la stessa rete.")
        if scans:
            check_scans()
    finally:
        clean_board()
    print(f"\nFatto: letti {len(result['events'])} eventi via Wi-Fi. Riapri il pannello e potrai staccare il cavo.")


def package_files():
    """Files the board needs, from the root of the repository: no tests, no caches."""
    found = []
    for name in PACKAGE:
        path = ROOT / name
        items = [path] if path.is_file() else sorted(path.rglob("*")) if path.is_dir() else []
        for item in items:
            parts = item.relative_to(ROOT).parts
            if not item.is_file() or "__pycache__" in parts or "tests" in parts:
                continue
            if item.suffix == ".pyc" or item.name.startswith("test_"):
                continue
            found.append(item)
    return found


def make_archive(target, files):
    """One tar file with the package, as the board reads it: Linux line endings, root owner."""
    with tarfile.open(target, "w") as tar:
        for item in files:
            data = unix_bytes(item)
            info = tarfile.TarInfo(item.relative_to(ROOT).as_posix())
            info.size = len(data)
            info.mode = 0o755 if item.suffix == ".sh" or item.parent.name == "bin" else 0o644
            info.uid = info.gid = 0
            info.uname = info.gname = "root"
            tar.addfile(info, io.BytesIO(data))
    return target


def free_mb():
    """Free space on the board's system disk, in MB, or None if unknown."""
    text = ask("df -Pm /var 2>/dev/null | tail -n 1 | awk '{print $4}'")
    return int(text) if text.isdigit() else None


def confirm():
    try:
        return input("Procedo? (s/n) ").strip().lower() in ("s", "si", "sì")
    except (EOFError, KeyboardInterrupt):
        return False


def ports(text):
    """The port numbers in the local-address column of `ss -H` output."""
    found = set()
    for line in text.splitlines():
        fields = line.split()
        if len(fields) > 3 and fields[3].rsplit(":", 1)[-1].isdigit():
            found.add(int(fields[3].rsplit(":", 1)[-1]))
    return found


def expected_ports():
    """The ports of the modules that are on, from the board's own configuration: (tcp, udp), or None."""
    try:
        found = migra.ports_of(migra.check(json.loads(ask(f"cat {CONF} 2>/dev/null"))))
    except (ValueError, migra.ConfigError):
        return None
    return tuple(sorted({port for proto, port, _ in found if proto == kind}) for kind in ("tcp", "udp"))


def check_all(board):
    """Everything that must work after an update. Returns the problems; an empty list means all is well."""
    missing = []
    if ask("systemctl is-active canary") != "active":
        missing.append("il servizio dell'honeypot non e' attivo")
    tcp, udp = ports(ask("ss -H -ltn")), ports(ask("ss -H -lun"))
    wanted = expected_ports()
    if wanted is None:
        missing.append("la configurazione della scheda non si legge, quindi non ho controllato le porte")
        wanted = (), ()
    gone = [str(p) for p in wanted[0] if p not in tcp] + [f"{p} (UDP)" for p in wanted[1] if p not in udp]
    if gone:
        missing.append("porte non in ascolto: " + ", ".join(gone))
    if reader_state() != "aggiornato":
        missing.append("il comando di lettura Wi-Fi non e' aggiornato")
    if not trust_board(board["ip"]) or pannello.read_wifi()["state"] != "ok":
        missing.append("la lettura via Wi-Fi non funziona")
    if ask("systemctl is-active canary-scansioni.service") != "active":
        missing.append("il rilevamento delle scansioni non e' attivo")
    if ask("systemctl is-active canary-muro.service") != "active":
        missing.append("il muro (filtro di rete) non e' attivo")
    return missing


def update(folder, board):
    if not Path(pannello.SSH).is_file():
        fail("manca il Client OpenSSH di Windows (Impostazioni, Sistema, Funzionalita' facoltative).")
    mac = board_mac(board)
    files = package_files()
    archive = make_archive(folder / "pacchetto.tar", files)
    size = archive.stat().st_size / 2**20
    key = make_key()
    copy_unix(key.with_name("chiave.pub"), folder / "chiave.pub")
    (folder / "leggi.sh").write_bytes(f"#!/bin/sh\n{pannello.REMOTE}\n".encode())
    free = free_mb()
    if free is None:
        fail("non riesco a controllare lo spazio libero sulla scheda.")
    if free < ROOM_MB:
        fail(f"poco spazio sulla scheda: liberi {free} MB, servono almeno {ROOM_MB} MB. Nessuna modifica fatta.")
    print(
        f"\nCosa cambiera' sulla scheda:\n"
        f"  - l'honeypot sara' sostituito con i file di questo PC ({len(files)} file, circa {size:.1f} MB);\n"
        f"  - prima fara' una copia di sicurezza in /var/backups/canary, e se qualcosa fallisce torna indietro;\n"
        f"  - l'accesso Wi-Fi per leggere il registro sara' preparato di nuovo per questo PC (indirizzo {mac});\n"
        f"  - alla fine controllo che il servizio, le porte, la lettura Wi-Fi, le scansioni e il muro funzionino.\n"
    )
    if not confirm():
        print("\nAnnullato: non ho cambiato niente sulla scheda.")
        return
    try:
        ask(f"rm -rf {REMOTE_DIR}; mkdir -m 700 {REMOTE_DIR}")
        send(archive, f"{REMOTE_DIR}/pacchetto.tar", "il pacchetto")
        extracted = ask(
            f"tar -xf {REMOTE_DIR}/pacchetto.tar -C {REMOTE_DIR} && rm -f {REMOTE_DIR}/pacchetto.tar"
            f" && [ -f {REMOTE_DIR}/raspberry/aggiorna.sh ] && echo ok"
        )
        if extracted != "ok":
            fail("non riesco a scompattare i file sulla scheda.")
        # Next to accesso-wifi.sh, as setup() does.
        send(folder / "chiave.pub", f"{REMOTE_DIR}/raspberry/chiave.pub", "la chiave")
        send(folder / "leggi.sh", f"{REMOTE_DIR}/raspberry/leggi.sh", "il comando di lettura")
        code = run_root(f"bash {REMOTE_DIR}/raspberry/aggiorna.sh {mac}")
        if code is None:
            fail("la password non e' stata accettata, o l'operazione e' stata annullata. Nessuna modifica fatta.")
        if code != 0:
            fail(f"l'aggiornamento non e' riuscito (codice {code}). Se lo script ha rimesso la versione di prima, lo vedi nei messaggi sopra.")
        problems = check_all(board)
    finally:
        clean_board()
    if problems:
        fail("l'aggiornamento e' finito, ma non tutto funziona: " + "; ".join(problems) + ". Prova --stato.")
    print("\nFatto: honeypot aggiornato. Servizio, porte, lettura Wi-Fi, scansioni e muro funzionano.")


def rollback(folder, board):
    copy_unix(UPDATE, folder / UPDATE.name)
    print("\nLa scheda tornera' alla versione di prima dell'ultimo aggiornamento.")
    if not confirm():
        print("\nAnnullato: non ho cambiato niente sulla scheda.")
        return
    try:
        push(folder)
        code = run_root(f"bash {REMOTE_DIR}/aggiorna.sh --indietro")
        if code is None:
            fail("la password non e' stata accettata, o l'operazione e' stata annullata. Nessuna modifica fatta.")
        if code != 0:
            fail(f"il ritorno alla versione di prima non e' riuscito (codice {code}). Leggi i messaggi sopra.")
        if ask("systemctl is-active canary") != "active":
            fail("la scheda e' tornata indietro, ma l'honeypot non e' attivo. Prova --stato.")
    finally:
        clean_board()
    print("\nFatto: la scheda e' tornata alla versione di prima. Honeypot attivo.")


def status(board):
    """Read-only, no password: what is ready on the board, and what needs the cable."""
    cable = board.get("serial") is not None
    saved = pannello.wifi_address()
    wifi = pannello.read_wifi() if saved else {}
    service = board.get("service") or wifi.get("service")
    if service is None:
        honeypot = "non so, serve il cavo o un Wi-Fi gia' preparato"
    elif service == "active":
        honeypot = "attivo"
    else:
        honeypot = f"non attivo ({service})"
    if saved is None:
        reading = "non preparata: lancia collega-wifi.cmd"
    elif wifi.get("state") == "ok":
        reading = "preparata, funziona"
    else:
        reading = "preparata, ma ora non risponde: controlla che PC e scheda usino la stessa rete"
    if cable:
        scans = "attivo" if ask("systemctl is-active canary-scansioni.service") == "active" else "non attivo: lancia aggiorna-honeypot.cmd"
        command = {
            None: "non trovato: la lettura Wi-Fi non e' preparata",
            "aggiornato": "aggiornato",
            "vecchio": "da aggiornare: lancia collega-wifi.cmd",
        }[reader_state()]
        new = "si" if ask("ls /opt/canary/venv/lib/python3*/site-packages/winrpc_module.py 2>/dev/null") else "no"
        muro = "attivo" if ask("systemctl is-active canary-muro.service") == "active" else "non attivo"
    else:
        scans = command = new = muro = "non so, serve il cavo"
    rows = [
        ("Cavo USB", "collegato" if cable else "non collegato"),
        ("Honeypot", honeypot),
        ("Moduli Windows nuovi installati", new),
        ("Lettura Wi-Fi", reading),
        ("Rilevamento scansioni", scans),
        ("Muro (filtro di rete)", muro),
        ("Comando di lettura sulla scheda", command),
    ]
    print("\nStato della scheda:")
    for name, text in rows:
        print(f"  {name}: {text}")


if __name__ == "__main__":
    ADB = pannello.find_adb()
    BOARD = pannello.read_usb()
    SERIAL = BOARD.get("serial")
    if "--stato" in sys.argv:
        status(BOARD)
    else:
        if ADB is None:
            fail("manca adb: installa Arduino App Lab.")
        if SERIAL is None:
            fail("collega la scheda con il cavo USB e aspetta un minuto.")
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            if "--undo" in sys.argv:
                undo(folder)
            elif "--aggiorna" in sys.argv:
                update(folder, BOARD)
            elif "--indietro" in sys.argv:
                rollback(folder, BOARD)
            else:
                setup(folder, BOARD, "--scansioni" in sys.argv)
