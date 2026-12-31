"""Lets this PC read the honeypot log over Wi-Fi: one setup, with the USB cable.

Usage: python pannello/wifi.py          (set up)
       python pannello/wifi.py --undo   (remove, on the board and here)
The board asks for its sudo password in this window: nothing here reads or stores it.
"""

import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pannello

SETUP = Path(__file__).resolve().parent.parent / "raspberry" / "accesso-wifi.sh"
REMOTE_DIR = "/home/arduino/.canary-wifi"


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


def run_setup(argument):
    print("\nLa scheda chiede la sua password: mentre scrivi non compare nulla, e' normale.\n")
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


def setup(folder, board):
    if not Path(pannello.SSH).is_file():
        fail("manca il Client OpenSSH di Windows (Impostazioni, Sistema, Funzionalita' facoltative).")
    ip, pc = board["ip"], board["pc"]
    if not ip or not pc:
        fail("la scheda non e' collegata al Wi-Fi.")
    # The address of the network card, as the board itself sees it.
    seen = ask(f"ping -c 1 -W 2 {pc} >/dev/null; ip neigh show {pc} dev wlan0")
    mac = re.search(r"lladdr ((?:[0-9a-f]{2}:){5}[0-9a-f]{2})", seen)
    if not mac:
        fail("la scheda non vede questo PC in rete: devono usare lo stesso Wi-Fi.")

    pannello.WIFI_DIR.mkdir(parents=True, exist_ok=True)
    key = pannello.WIFI_DIR / "chiave"
    if not key.exists():
        # A neutral comment: the default one is the name of the user and of the PC.
        keygen = str(Path(pannello.SSH).with_name("ssh-keygen.exe"))
        subprocess.run([keygen, "-q", "-t", "ed25519", "-N", "", "-C", "canary", "-f", str(key)], check=True)
    copy_unix(SETUP, folder / SETUP.name)
    copy_unix(key.with_name("chiave.pub"), folder / "chiave.pub")
    (folder / "leggi.sh").write_bytes(f"#!/bin/sh\n{pannello.REMOTE}\n".encode())
    push(folder)
    run_setup(mac[1])

    # Read over the cable, so the first Wi-Fi connection already knows the real board.
    host = ask("cat /etc/canary-lettura/host_key.pub")
    if not re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/=]+ canary", host):
        fail("la scheda non ha completato la preparazione. Rileggi i messaggi qui sopra e riprova.")
    (pannello.WIFI_DIR / "known_hosts").write_text(f"{pannello.WIFI_ALIAS} {host}\n", encoding="ascii")
    pannello.save_wifi(ip)
    result = pannello.read_wifi()
    if result["state"] != "ok":
        fail("la scheda e' pronta, ma la lettura via Wi-Fi non riesce. Controlla che PC e scheda usino la stessa rete.")
    print(f"\nFatto: letti {len(result['events'])} eventi via Wi-Fi. Riapri il pannello e potrai staccare il cavo.")


if __name__ == "__main__":
    ADB = pannello.find_adb()
    if ADB is None:
        fail("manca adb: installa Arduino App Lab.")
    BOARD = pannello.read_usb()
    SERIAL = BOARD.get("serial")
    if SERIAL is None:
        fail("collega la scheda con il cavo USB e aspetta un minuto.")
    with tempfile.TemporaryDirectory() as temp:
        undo(Path(temp)) if "--undo" in sys.argv else setup(Path(temp), BOARD)
