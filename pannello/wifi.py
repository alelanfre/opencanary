"""Lets this PC read the honeypot log over Wi-Fi: one setup, with the USB cable.

Usage: python pannello/wifi.py                 (set up)
       python pannello/wifi.py --scansioni     (set up, and also record port scans: one password)
       python pannello/wifi.py --undo          (remove, on the board and here)
       python pannello/wifi.py --stato         (look at the board, no password)
The board asks for its sudo password in this window: nothing here reads or stores it.
"""

import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pannello

RASPBERRY = Path(__file__).resolve().parent.parent / "raspberry"
SETUP = RASPBERRY / "accesso-wifi.sh"
SCANS = [RASPBERRY / "scansioni.sh", RASPBERRY / "scansioni.py"]
REMOTE_DIR = "/home/arduino/.canary-wifi"
READER_DIR = "/etc/canary-lettura"
SCAN_DIR = "/var/log/canary-scansioni"
SCAN_LOG = f"{SCAN_DIR}/scansioni.log"


def fail(text):
    sys.exit(f"\nErrore: {text}")


def adb(*command, **options):
    return subprocess.run([ADB, "-s", SERIAL, *command], **options)


def ask(command):
    run = adb("shell", command, capture_output=True, timeout=20)
    return run.stdout.decode("utf-8", "replace").replace("\r", "").strip()


def push(folder):
    ask(f"rm -rf {REMOTE_DIR}; mkdir -m 700 {REMOTE_DIR}")
    for path in folder.iterdir():
        if adb("push", str(path), f"{REMOTE_DIR}/{path.name}", capture_output=True).returncode:
            fail("non riesco a copiare i file sulla scheda.")


def run_setup(argument, scans=False):
    print("\nLa scheda chiede la sua password: mentre scrivi non compare nulla, e' normale.\n")
    if scans:
        # One sudo call for both: the second script runs only if the first one worked.
        script = f"bash {REMOTE_DIR}/scansioni.sh && bash {REMOTE_DIR}/accesso-wifi.sh {argument}"
        adb("shell", "-t", f"sudo sh -c '{script}'")
    else:
        adb("shell", "-t", f"sudo bash {REMOTE_DIR}/accesso-wifi.sh {argument}")
    ask(f"rm -rf {REMOTE_DIR}")


def copy_unix(source, target):
    """Bash does not accept Windows line endings, which git may add."""
    target.write_bytes(source.read_bytes().replace(b"\r\n", b"\n"))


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


def setup(folder, board, scans=False):
    if not Path(pannello.SSH).is_file():
        fail("manca il Client OpenSSH di Windows (Impostazioni, Sistema, Funzionalita' facoltative).")
    ip, pc = board["ip"], board["pc"]
    if not ip or not pc:
        fail("la scheda non e' collegata al Wi-Fi.")
    # The address of the network card, as the board itself sees it.
    seen = ask(f"ping -c 1 -W 2 {pc} >/dev/null; ip neigh show {pc} dev wlan0")
    mac = find_mac(seen)
    if not mac:
        fail("la scheda non vede questo PC in rete: devono usare lo stesso Wi-Fi.")

    pannello.WIFI_DIR.mkdir(parents=True, exist_ok=True)
    key = pannello.WIFI_DIR / "chiave"
    if not key.exists():
        # A neutral comment: the default one is the name of the user and of the PC.
        keygen = str(Path(pannello.SSH).with_name("ssh-keygen.exe"))
        subprocess.run([keygen, "-q", "-t", "ed25519", "-N", "", "-C", "canary", "-f", str(key)], check=True)
    copy_unix(SETUP, folder / SETUP.name)
    if scans:
        for path in SCANS:
            copy_unix(path, folder / path.name)
    copy_unix(key.with_name("chiave.pub"), folder / "chiave.pub")
    (folder / "leggi.sh").write_bytes(f"#!/bin/sh\n{pannello.REMOTE}\n".encode())
    push(folder)
    run_setup(mac, scans)
    # An old command from an earlier setup still answers: only this tells that the new one is there.
    if reader_state() != "aggiornato":
        fail("la preparazione sulla scheda non e' finita. Leggi i messaggi qui sopra e riprova.")

    # Read over the cable, so the first Wi-Fi connection already knows the real board.
    host = ask("cat /etc/canary-lettura/host_key.pub")
    if not re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/=]+ canary", host):
        fail("la scheda non ha completato la preparazione. Rileggi i messaggi qui sopra e riprova.")
    (pannello.WIFI_DIR / "known_hosts").write_text(f"{pannello.WIFI_ALIAS} {host}\n", encoding="ascii")
    pannello.save_wifi(ip)
    result = pannello.read_wifi()
    if result["state"] != "ok":
        fail("la scheda e' pronta, ma la lettura via Wi-Fi non riesce. Controlla che PC e scheda usino la stessa rete.")
    if scans:
        check_scans()
    print(f"\nFatto: letti {len(result['events'])} eventi via Wi-Fi. Riapri il pannello e potrai staccare il cavo.")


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
        scans = "attivo" if ask("systemctl is-active canary-scansioni.service") == "active" else "non attivo: lancia attiva-scansioni.cmd"
        command = {
            None: "non trovato: la lettura Wi-Fi non e' preparata",
            "aggiornato": "aggiornato",
            "vecchio": "da aggiornare: lancia collega-wifi.cmd",
        }[reader_state()]
    else:
        scans = command = "non so, serve il cavo"
    rows = [
        ("Cavo USB", "collegato" if cable else "non collegato"),
        ("Honeypot", honeypot),
        ("Lettura Wi-Fi", reading),
        ("Rilevamento scansioni", scans),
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
            undo(Path(temp)) if "--undo" in sys.argv else setup(Path(temp), BOARD, "--scansioni" in sys.argv)
