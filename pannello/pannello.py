"""Local dashboard for the canary honeypot: reads its log over USB (adb),
or over Wi-Fi after pannello/wifi.py has prepared it.

Usage: python pannello/pannello.py   ->  http://localhost:8765
Standard library only. Listens on this PC only.
"""

import hashlib
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import webbrowser
from collections import Counter, deque
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import segnali

DEMO = "--demo" in sys.argv  # fake data from demo.py, never the board
PORT = 8766 if DEMO else 8765
HERE = Path(__file__).resolve().parent
GROUP_SECONDS = 120  # repeated events this close together form one group
ALERT_COUNT, ALERT_SECONDS = 10, 300  # ten alerts this close: automatic
SCAN_SERVICES, SCAN_SECONDS = 4, 60  # four services this close: a scan
CACHE_SECONDS = 3
BUILD_SECONDS = 5  # how often the page files are hashed again
# Written by wifi.py: key, identity and address of the board. Never in the project folder.
WIFI_DIR = Path.home() / ".ssh" / "canary-lettura"
WIFI_ALIAS, WIFI_USER, WIFI_PORT = "canary-lettura", "canary-lettura", 49670
SSH = str(Path(os.environ.get("SystemRoot", "C:/Windows")) / "System32/OpenSSH/ssh.exe")
# The only files the page may ask for.
FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/stile.css": ("stile.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/testi.js": ("testi.js", "text/javascript; charset=utf-8"),
    "/grafici.js": ("grafici.js", "text/javascript; charset=utf-8"),
    "/impostazioni.js": ("impostazioni.js", "text/javascript; charset=utf-8"),
    "/indagine.js": ("indagine.js", "text/javascript; charset=utf-8"),
    "/credenziali.js": ("credenziali.js", "text/javascript; charset=utf-8"),
    "/tabella.js": ("tabella.js", "text/javascript; charset=utf-8"),
    "/rapporto.js": ("rapporto.js", "text/javascript; charset=utf-8"),
    "/comandi.js": ("comandi.js", "text/javascript; charset=utf-8"),
    "/filtri.js": ("filtri.js", "text/javascript; charset=utf-8"),
    "/aiuto.js": ("aiuto.js", "text/javascript; charset=utf-8"),
}

# What `tail` in REMOTE takes from each file: events of the honeypot, port scans.
FULL, FULL_SCANS = 5000, 1000
# `tail` caps what we transfer; rotated files come first or last, we sort later.
REMOTE = (
    "[ -d /etc/opencanaryd ] || exit;"  # another device, such as a phone
    "echo @@service $(systemctl is-active canary);"
    "echo @@ip $(ip -4 -o addr show scope global wlan0 | awk '{print $4}' | cut -d/ -f1);"
    "echo @@router $(ip -4 route show default dev wlan0 | awk 'NR==1{print $3}');"
    "if [ -r /var/log/canary/canary.log ];"
    "then echo @@log; tail -q -n 5000 /var/log/canary/canary.log*;"
    # Port scans, if raspberry/scansioni.sh was run.
    "tail -q -n 1000 /var/log/canary-scansioni/scansioni.log* 2>/dev/null;"
    "else echo @@denied; fi"
)

WINDOWS_PORTS = {
    135: "servizi di Windows",
    139: "condivisione file",
    445: "condivisione file",
}


def find_adb():
    local = Path(os.environ.get("LOCALAPPDATA", ""))
    arduino = local / "Arduino15/packages/arduino/tools/adb"
    candidates = [local / "Android/Sdk/platform-tools/adb.exe"]
    candidates += sorted(arduino.glob("*/adb.exe"), reverse=True)
    for path in candidates:
        if path.is_file():
            return str(path)
    return shutil.which("adb")


def port_list(data):
    """'80, 443 e altre 57': the ports of one scan, in few words."""
    ports, count = data.get("PORTS"), data.get("COUNT")
    ports = [str(p) for p in ports if isinstance(p, int)] if isinstance(ports, list) else []
    more = (count if isinstance(count, int) else 0) - len(ports[:12])
    text = ", ".join(ports[:12])
    if not text or more <= 0:
        return text or None
    return text + (" e un’altra" if more == 1 else f" e altre {more}")


RPC_ACTIONS = {
    "collegamento": "Si è collegato ai servizi di Windows",
    "bind": "Si è collegato ai servizi di Windows",
    "estraneo": "Ha mandato dati che i servizi di Windows non capiscono",
    "nome": "Ha chiesto il nome del PC",
    "elenco": "Ha chiesto l’elenco dei servizi",
}
SMB_ACTIONS = {
    "SMB1": "Ha cercato una vecchia falla di Windows (SMB1)",
    "dialetti": "Ha chiesto quali versioni della condivisione file usa il PC e se n’è andato",
    "estraneo": "Ha mandato dati che la condivisione file non capisce",
}
NAME_ACTIONS = {
    "nome": "Ha cercato il nome del finto PC",
    "stato": "Ha chiesto lo stato dei nomi del finto PC",
    "indirizzo": "Ha cercato l’indirizzo del finto PC",
}
SCAN_ACTIONS = {
    "nascosta": "Ha cercato porte aperte di nascosto",
    "udp": "Ha cercato porte aperte (UDP)",
}
NAME_SERVICE = "Nome in rete"  # name lookups are not port scans


def plain(data, key):
    """Text from the log, cut to 256 characters; None when absent or not text."""
    value = data.get(key)
    if not isinstance(value, str) or not value.strip():
        return None
    return value.strip()[:256]


def note(row, data, key, name):
    """Copy one optional text of the log into the row."""
    value = plain(data, key)
    if value is not None:
        row[name] = value


def parse_events(lines):
    """Turn raw log lines into rows for the page, newest first."""
    raw = []
    for line in lines:
        try:
            event = json.loads(line)
        except ValueError:
            continue  # line cut by log rotation
        if isinstance(event, dict) and event.get("logtype") != 1001:
            raw.append(event)
    raw.sort(key=lambda e: str(e.get("utc_time", "")))

    rows = []
    ssh = {}  # one SSH connection logs several events: show them as one row
    shares = {}  # same idea for the fake file share (port 445), kept apart from SSH
    remote = {}  # and for the fake Remote Desktop (port 3389): [row, already logged in]
    for event in raw:
        kind = event.get("logtype")
        data = event.get("logdata")
        data = data if isinstance(data, dict) else {}
        port = event.get("dst_port")
        when = str(event.get("utc_time", ""))[:26].replace(" ", "T") + "Z"
        row = {
            "time": when,
            "port": port if isinstance(port, int) and port > 0 else None,
            "first": when,  # never changes, while a login on this connection moves "time"
            "source": str(event.get("src_host", "")),
            "user": None,
            "password": None,
            "client": None,
            "device": None,
        }

        def text(key):
            value = data.get(key)
            return None if value is None else str(value)

        if kind in (4000, 4001, 4002, 99004):
            key = (event.get("src_host"), event.get("src_port"))
            if kind == 4000:
                ssh.pop(key, None)
            previous = ssh.get(key)  # [row, a password was tried on it]
            if previous is None or (kind == 4002 and previous[1]):
                row.update(service="SSH", level="medio")
                row["what"] = "Si è collegato senza provare password"
                rows.append(row)
                previous = ssh[key] = [row, False]
            row = previous[0]
            row["client"] = text("REMOTEVERSION") or row["client"]
            note(row, data, "CLIENT", "tool")
            if kind == 4002:
                previous[1] = True
                row["time"] = when  # a password is news even on a known connection
                row.update(level="alto", what="Ha provato ad accedere")
                row.update(user=text("USERNAME"), password=text("PASSWORD"))
            elif kind == 99004:  # a key is an attempt too; it keeps a password already tried
                row["time"] = when
                row["level"] = "alto"
                if not previous[1]:
                    row["what"] = "Ha provato a entrare con una chiave"
                    note(row, data, "USERNAME", "user")
                note(row, data, "FINGERPRINT", "fingerprint")
            continue

        if kind in (99000, 99001):
            key = (event.get("src_host"), event.get("src_port"))
            previous = shares.get(key)
            if kind == 99000 or previous is None or previous["level"] == "alto":
                row.update(service="Condivisione file", level="medio")
                row["what"] = "Si è collegato alla condivisione file, senza provare ad accedere"
                rows.append(row)
                shares[key] = row
            else:
                row = previous
            if kind == 99001:
                row["time"] = when  # an access attempt is news even on a known connection
                row["device"] = text("WORKSTATION") or row["device"]
                row["user"] = text("USERNAME")
                note(row, data, "CLIENT", "tool")
                note(row, data, "DIALECT", "dialect")
                if row["user"]:
                    row.update(level="alto", what="Ha provato ad accedere")
                else:  # empty name: Windows only asked for the list of folders
                    row.update(level="medio", what="Ha chiesto l’elenco delle cartelle senza dare un nome")
            continue

        if kind == 99008:
            key = (event.get("src_host"), event.get("src_port"))
            previous = shares.get(key)
            if previous is None:  # the connection opened before this log was read
                row.update(service="Condivisione file", level="medio")
                rows.append(row)
                shares[key] = row
            else:
                row = previous
            if row["level"] != "alto":  # a login already logged is the bigger news
                row.update(level="medio", what=SMB_ACTIONS.get(plain(data, "ACTION"), "Ha mandato dati alla condivisione file"))
            note(row, data, "CLIENT", "tool")
            note(row, data, "DIALECT", "dialect")
            continue

        if kind in (99002, 99003):
            key = (event.get("src_host"), event.get("src_port"))
            state = remote.get(key)
            if kind == 99002 or state is None or state[1]:  # a second login gets its own row
                row.update(service="Desktop remoto", level="medio")
                row["what"] = "Si è collegato a Desktop remoto, senza provare ad accedere"
                row["user"] = text("USERNAME") or None
                rows.append(row)
                state = remote[key] = [row, False]
            row = state[0]
            note(row, data, "CLIENT", "tool")
            note(row, data, "PROTOCOLS", "protocol")
            if kind == 99003:
                row["time"] = when  # an access attempt is news even on a known connection
                row["device"] = text("WORKSTATION") or row["device"]
                row["user"] = text("USERNAME") or None
                state[1] = True
                if row["user"]:
                    row.update(level="alto", what="Ha provato ad accedere")
                else:  # empty name: the client asked to enter without naming anyone
                    row.update(level="medio", what="Ha chiesto di entrare senza dare un nome")
            continue

        if kind == 99005:  # port 135: one row per connection, with its most telling action
            row.update(service="Porta 135", level="medio", what=RPC_ACTIONS.get(plain(data, "ACTION"), "Ha bussato alla porta 135 (servizi di Windows)"))
            rows.append(row)
            continue

        if kind == 99006:  # port 139: the name the client gave, if any
            calling = plain(data, "CALLING")
            row.update(service="Porta 139", level="medio", what="Ha bussato alla porta 139 (condivisione file)")
            if calling:
                row.update(what="Ha bussato alla porta 139 (condivisione file) dando un nome", device=calling)
            rows.append(row)
            continue

        if kind == 99007:  # a question about our name on the network (NetBIOS or LLMNR)
            row.update(service=NAME_SERVICE, level="basso", what=NAME_ACTIONS.get(plain(data, "TYPE"), "Ha cercato un nome sulla rete"))
            note(row, data, "PROTOCOL", "protocol")
            note(row, data, "QUERY", "asked")
            rows.append(row)
            continue

        if kind == 99009:  # port 7680: it accepts and keeps quiet
            row.update(service="Porta 7680", level="basso", what="Ha bussato alla porta 7680 (Ottimizzazione recapito)")
            rows.append(row)
            continue

        if kind == 99010:
            row.update(service="Scansione di porte", level="medio", what=SCAN_ACTIONS.get(plain(data, "KIND"), "Ha cercato porte aperte"))
            row["ports"] = port_list(data)
            rows.append(row)
            continue

        row["client"] = text("USERAGENT")
        if kind == 3000:
            row.update(service="Pagina web", level="basso")
            row["what"] = "Ha aperto la finta schermata di Windows"
        elif kind == 3001:
            row.update(service="Pagina web", level="alto")
            row["what"] = "Ha provato ad accedere"
            row.update(user=text("USERNAME"), password=text("PASSWORD"))
        elif kind == 14001:
            row.update(service="Desktop remoto", level="alto")
            row["what"] = "Ha provato ad accedere"
            row["user"] = text("USERNAME")
        elif kind == 18001 and port in WINDOWS_PORTS:
            row.update(service=f"Porta {port}", level="medio")
            row["what"] = f"Ha bussato alla porta {port} ({WINDOWS_PORTS[port]})"
        elif kind == 18001:
            row.update(service=f"Porta {port}", level="medio")
            row["what"] = f"Ha bussato alla porta {port}"
        elif kind == 2000:
            row.update(service="FTP", level="alto", what="Ha provato ad accedere")
            row.update(user=text("USERNAME"), password=text("PASSWORD"))
        else:
            row.update(service=f"Porta {port}", level="medio")
            row["what"] = f"Altro evento (tipo {kind})"
        rows.append(row)
    rows.sort(key=lambda r: r["time"], reverse=True)
    return rows


def read_time(text):
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None


def analyse(rows):
    """Tag rows (newest first) with their group; return what each source did."""
    sources = {}
    open_groups = {}  # (source, service, level, what) -> [time of last event, group]
    names = {}  # how many groups already use each name
    alerts = {}  # source -> times of its last alto events
    scans = {}  # source -> (events of the last 60 s, count per service)
    ids = Counter()  # how many rows already have this base id
    for row in reversed(rows):  # oldest first
        when = read_time(row["time"])
        source = row["source"]
        base = f"{row['first']}|{source}|{row['service']}"
        ids[base] += 1
        # Same log, same id: the page uses it to find the next or previous event.
        row["id"] = base if ids[base] == 1 else f"{base}|{ids[base] - 1}"
        stat = sources.setdefault(source, {"attempts": 0, "automatic": None, "scan": None})
        if row["level"] == "alto":
            stat["attempts"] += 1
        key = (source, row["service"], row["level"], row["what"])
        last = open_groups.get(key)
        if when is None or last is None or (when - last[0]).total_seconds() > GROUP_SECONDS:
            name = f"{source}|{row['service']}|{row['level']}|{row['time']}"
            count = names.get(name, 0)
            names[name] = count + 1
            row["group"] = name if count == 0 else f"{name}|{count}"
            if when is not None:
                open_groups[key] = [when, row["group"]]
        else:
            last[0] = when
            row["group"] = last[1]
        if when is None:
            continue  # unreadable time: no windows
        if row["level"] == "alto":
            recent = alerts.setdefault(source, deque(maxlen=ALERT_COUNT))
            recent.append(when)
            if len(recent) == ALERT_COUNT and (when - recent[0]).total_seconds() <= ALERT_SECONDS:
                stat["automatic"] = row["time"]
        window, count = scans.setdefault(source, (deque(), Counter()))
        if row["service"] != NAME_SERVICE:  # a name lookup is not a port scan
            window.append((when, row["service"]))
            count[row["service"]] += 1
        while window and (when - window[0][0]).total_seconds() > SCAN_SECONDS:
            service = window.popleft()[1]
            count[service] -= 1
            if count[service] == 0:
                del count[service]
        if len(count) >= SCAN_SERVICES or "ports" in row:
            stat["scan"] = row["time"]
    return sources


def was_cut(lines):
    """True when `tail` may have left older lines out. Counts the lines as read: several of
    them can become one row. A rotated file is always longer than what `tail` takes."""
    scans = sum('"logtype": 99010' in line for line in lines)
    return len(lines) - scans >= FULL or scans >= FULL_SCANS


def parse_output(output):
    head, sep, log = output.partition("@@log\n")
    result = {"service": None, "ip": None, "router": None, "events": [], "sources": {}}
    for line in head.splitlines():
        name, _, value = line.partition(" ")
        if name in ("@@service", "@@ip", "@@router"):
            result[name[2:]] = value.strip() or None
    if result["service"] is None:
        result["state"] = "disconnected"
    elif not sep:
        result["state"] = "denied"
    else:
        result["state"] = "ok"
        lines = log.splitlines()
        result["events"] = parse_events(lines)
        result["full"] = was_cut(lines)
        result["sources"] = analyse(result["events"])
        result.update(segnali.add_signals(result["events"], result["sources"], datetime.now(timezone.utc)))
    return result


def own_address(board_ip):
    """Address of this PC as the honeypot sees it (no packet is sent)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((board_ip, 9))
            return s.getsockname()[0]
    except (OSError, TypeError):
        return None


def run_command(*command):
    try:
        run = subprocess.run(
            command,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=15,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        return run.stdout.decode("utf-8", "replace").replace("\r\n", "\n")
    except (subprocess.TimeoutExpired, OSError):
        return ""


def parse_devices(output):
    # The USB device chooses its serial, and the page puts it in a command to
    # paste: accept only harmless characters.
    return re.findall(r"^([A-Za-z0-9][A-Za-z0-9._:-]*)\s+device\s*$", output, re.M)


def usb_problem(output):
    """Why no board answered: 'unauthorized' if a device still waits for this PC."""
    for line in output.splitlines():
        fields = line.split()
        if len(fields) == 2 and fields[1] == "unauthorized":
            return "unauthorized"
    return "disconnected"


def read_usb():
    adb = find_adb()
    if adb is None:
        return {"state": "no-adb", "events": []}
    listing = run_command(adb, "devices")
    result = parse_output("")
    for serial in parse_devices(listing):
        result = parse_output(run_command(adb, "-s", serial, "shell", REMOTE))
        if result["state"] != "disconnected":
            result.update(adb=adb, serial=serial)
            break
    if result["state"] == "disconnected":
        result["state"] = usb_problem(listing)
    result["pc"] = own_address(result["ip"]) if result["ip"] else None
    return result


def wifi_address():
    """Address of the board saved by wifi.py, or None if Wi-Fi reading is not set up."""
    try:
        return str(ipaddress.IPv4Address((WIFI_DIR / "indirizzo").read_text("ascii").strip()))
    except (OSError, ValueError):
        return None


def save_wifi(ip):
    try:
        (WIFI_DIR / "indirizzo").write_text(str(ipaddress.IPv4Address(ip)), "ascii")
    except (OSError, ValueError):
        pass  # the old address stays


def read_wifi():
    ip = wifi_address()
    options = {
        "BatchMode": "yes",
        "IdentitiesOnly": "yes",
        "StrictHostKeyChecking": "yes",
        "HostKeyAlias": WIFI_ALIAS,
        "UserKnownHostsFile": f'"{(WIFI_DIR / "known_hosts").as_posix()}"',
        "ConnectTimeout": "5",
        "Compression": "yes",
    }
    command = [SSH, "-F", "none", "-T", "-i", str(WIFI_DIR / "chiave"), "-p", str(WIFI_PORT)]
    for name, value in options.items():
        command += ["-o", f"{name}={value}"]
    result = parse_output(run_command(*command, f"{WIFI_USER}@{ip}"))
    if result["state"] != "ok":
        # The page can only offer to authorize over USB.
        return {"state": "no-wifi", "events": []}
    result.update(pc=own_address(ip), via="wifi")
    return result


def read_board():
    """The cable first, then Wi-Fi if it was set up."""
    result = read_usb()
    saved = wifi_address()
    if result["state"] == "ok":
        result["via"] = "usb"
        if saved and result["ip"] and result["ip"] != saved:
            save_wifi(result["ip"])  # the router gave the board another address
        return result
    if saved is None or result["state"] == "denied":
        return result
    return read_wifi()


class Board:
    """Shares one reading among all open tabs."""

    def __init__(self):
        self.lock = threading.Lock()
        self.when = 0
        self.body = b""

    def get(self):
        with self.lock:
            if not self.body or time.monotonic() - self.when > CACHE_SECONDS:
                try:
                    self.body = answer(read_board())
                    self.when = time.monotonic()
                except Exception:
                    # Not kept: the next request reads the board again.
                    return answer({"state": "failed", "events": []})
            return self.body


BOARD = Board()
BUILD = {"when": None, "value": ""}


def build_id():
    """Short hash of the page files: a changed value tells the page to ask for a reload."""
    now = time.monotonic()
    if BUILD["when"] is None or now - BUILD["when"] > BUILD_SECONDS:
        digest = hashlib.sha256()
        for name, _ in FILES.values():
            try:
                digest.update(name.encode() + (HERE / name).read_bytes())
            except OSError:
                pass  # a missing file adds nothing
        BUILD.update(when=now, value=digest.hexdigest()[:12])
    return BUILD["value"]


def answer(result):
    """JSON for the page, always with the build id."""
    return json.dumps(dict(result, build=build_id())).encode()
DEMO_BODIES = {}  # one answer per demo scene, so times stay the same on refresh
DEMO_LOCK = threading.Lock()


def demo_body(scene):
    import demo  # only needed in demo mode

    if scene not in demo.SCENES:
        scene = "attacco"
    with DEMO_LOCK:
        if scene not in DEMO_BODIES:
            result = parse_output(demo.output(scene, datetime.now(timezone.utc)))
            result["state"] = demo.STATES.get(scene, result["state"])
            if result["state"] == "denied":
                result.update(adb="adb", serial="DEMO")  # the page builds the command from these
            result["demo"] = True
            result["scenes"] = list(demo.SCENES)
            result["pc"] = "192.168.1.50" if result["state"] == "ok" else None
            DEMO_BODIES[scene] = answer(result)
        return DEMO_BODIES[scene]


class Handler(BaseHTTPRequestHandler):
    server_version = "pannello"

    def version_string(self):
        return "pannello"  # no Python version

    def do_GET(self):
        # Refuse other names for this address: a website could otherwise read
        # the log through the browser (DNS rebinding).
        if self.headers.get("Host") not in (f"localhost:{PORT}", f"127.0.0.1:{PORT}"):
            return self.send_error(403)
        url = urlsplit(self.path)
        # A page of another site asking for the log: refuse.
        fetch = self.headers.get("Sec-Fetch-Site")
        if url.path.startswith("/api/") and fetch not in (None, "same-origin", "none"):
            return self.send_error(403)
        if url.path in FILES:
            name, kind = FILES[url.path]
            try:
                body = (HERE / name).read_bytes()
            except OSError:
                return self.send_error(404)
            self.reply(body, kind)
        elif url.path == "/api/eventi" and DEMO:
            scene = parse_qs(url.query).get("scena", [""])[0]
            self.reply(demo_body(scene), "application/json")
        elif url.path == "/api/eventi":
            self.reply(BOARD.get(), "application/json")
        else:
            self.send_error(404)

    do_HEAD = do_GET  # same answer, no body (see reply)

    def reply(self, body, kind):
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; style-src 'self'; script-src 'self'; "
            "connect-src 'self'; img-src data:; base-uri 'none'; "
            "form-action 'none'; frame-ancestors 'none'",
        )
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def log_message(self, *args):
        pass


class Server(ThreadingHTTPServer):
    # On Windows address reuse would let two copies share the port.
    allow_reuse_address = os.name != "nt"
    daemon_threads = True


def main():
    url = f"http://localhost:{PORT}/"
    show = "--no-browser" not in sys.argv
    try:
        server = Server(("127.0.0.1", PORT), Handler)
    except OSError:
        print(f"Il pannello sembra gia' aperto: {url}")
        if show:
            webbrowser.open(url)
        return
    print(f"Pannello attivo su {url}\nPer chiuderlo: chiudi questa finestra o premi Ctrl+C.")
    if show:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
