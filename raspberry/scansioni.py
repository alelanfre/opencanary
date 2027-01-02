"""Turns the firewall notes about closed ports into port-scan events.

Started by canary-scansioni.service (see scansioni.sh). Reads the kernel log
from journalctl, writes one JSON line per scan. Standard library only.
"""

import ipaddress
import json
import logging
import os
import re
import selectors
import signal
import subprocess
import sys
import time
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler

LOG = "/var/log/canary-scansioni/scansioni.log"
CONF = "/etc/opencanaryd/opencanary.conf"
# The same words are in the firewall rules: porta = closed port, muta = odd TCP flags, udp = UDP.
NOTE = re.compile(r"canary-(porta|muta|udp) .*?\bSRC=([0-9a-fA-F.:]+) .*?\bPROTO=(TCP|UDP) .*?\bDPT=(\d+)\b")
KIND = {"porta": "normale", "muta": "nascosta", "udp": "udp"}
MIN_PORTS = {"normale": 3, "nascosta": 3, "udp": 10}  # fewer ports are normal in a home network
HOME_NOISE = {67, 68, 123, 137, 138, 1900, 5353, 5355}  # what home devices send all day
LOGTYPE = 99010
QUIET, LONGEST = 5, 30  # seconds: a scan ends when it pauses, or is told in parts
FORGET = 300  # a few ports this far apart are not a scan
MAX_SOURCES, MAX_PORTS, MAX_LISTED = 256, 1024, 50


def open_ports(conf):
    """Ports of the honeypot: it already records who touches them."""
    if not isinstance(conf, dict):
        raise ValueError("configurazione non valida")
    ports = (conf.get(key[: -len("enabled")] + "port") for key, on in conf.items() if key.endswith(".enabled") and on is True)
    return sorted({p for p in ports if type(p) is int and 0 < p < 65536})  # bool is not a port


def parse(line):
    """(kind, address, port) of a firewall note, or None. Checks protocol and noise."""
    note = NOTE.search(line)
    if not note:
        return None
    word, source, proto, port = note[1], note[2], note[3], int(note[4])
    if (word == "udp") != (proto == "UDP"):
        return None
    if word == "udp" and port in HOME_NOISE:
        return None
    return KIND[word], source, port


class Scans:
    def __init__(self):
        self.sources = {}  # (kind, address) -> [ports, first time, last time]

    def add(self, line, now):
        note = parse(line)
        if not note:
            return
        kind, source, port = note
        key = (kind, source)
        if key not in self.sources and len(self.sources) >= MAX_SOURCES and not self.make_room():
            return  # the table is full of real scans: forged addresses must not fill the memory
        state = self.sources.setdefault(key, [set(), now, now])
        if len(state[0]) < MAX_PORTS:
            state[0].add(port)
        state[2] = now

    def make_room(self):
        """Forgets the oldest source that is not a scan yet; False if there is none."""
        for key, (ports, _, _) in self.sources.items():
            if len(ports) < MIN_PORTS[key[0]]:
                del self.sources[key]
                return True
        return False

    def finished(self, now, final=False):
        """Events ready to be written: (kind, address, ports, seconds). final: write every open scan."""
        ready = []
        for key, (ports, first, last) in list(self.sources.items()):
            kind, source = key
            if len(ports) >= MIN_PORTS[kind]:
                if final or now - last >= QUIET or now - first >= LONGEST:
                    ready.append((kind, source, sorted(ports), int(last - first)))
                    del self.sources[key]
            elif now - first >= FORGET:
                del self.sources[key]
        return ready


def event(kind, source, ports, seconds, when):
    data = {"PORTS": ports[:MAX_LISTED], "COUNT": len(ports), "SECONDS": seconds}
    if kind != "normale":  # absent means a normal scan, as before
        data["KIND"] = kind
    return json.dumps(
        {
            "logtype": LOGTYPE,
            "utc_time": when.strftime("%Y-%m-%d %H:%M:%S.%f"),
            "src_host": source,
            "src_port": -1,
            "dst_port": -1,
            "logdata": data,
        }
    )


class Log(RotatingFileHandler):
    """Log file that survives a failed write: it is reported once, then scans go on."""

    def __init__(self, path):
        super().__init__(path, maxBytes=1_000_000, backupCount=2)
        self.failing = self.reported = False

    def emit(self, record):
        self.failing = False
        super().emit(record)
        self.reported &= self.failing  # a write that works re-arms the message

    def handleError(self, record):
        self.failing = True
        if not self.reported:
            self.reported = True
            print("Errore: impossibile scrivere nel registro delle scansioni (disco pieno?). Il servizio continua.", file=sys.stderr)


def ignored(path):
    """The networks of ip.ignorelist, the addresses the owner does not want in the log."""
    try:
        with open(path, encoding="utf-8") as f:
            listed = json.load(f).get("ip.ignorelist")
    except (OSError, ValueError, AttributeError):
        return []  # better a scan too many than one lost
    found = []
    for item in listed if isinstance(listed, list) else []:
        try:
            found.append(ipaddress.ip_network(str(item), strict=False))
        except ValueError:
            pass
    return found


def write(log, ready, conf=CONF):
    # Read at each scan: a change of the list needs no restart.
    skip = ignored(conf) if ready else []
    for kind, source, ports, seconds in ready:
        try:
            if any(ipaddress.ip_address(source) in network for network in skip):
                continue
        except ValueError:
            pass  # not an address: written as it is
        log.info(event(kind, source, ports, seconds, datetime.now(timezone.utc)))


def ports_command(path):
    """Prints the honeypot ports for the panel, or exits with an error."""
    try:
        with open(path) as f:
            ports = open_ports(json.load(f))
    except (OSError, ValueError):
        sys.exit(f"Errore: {path} non si legge o non e' una configurazione valida.")
    print(", ".join(map(str, ports)))


def main():
    log = logging.Logger("scansioni")
    log.addHandler(Log(LOG))
    journal = subprocess.Popen(
        ["journalctl", "-k", "-f", "-n", "0", "-o", "cat"], stdout=subprocess.PIPE, bufsize=0
    )
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))  # systemd stops us this way
    scans, rest = Scans(), b""
    try:
        with selectors.DefaultSelector() as wait:
            wait.register(journal.stdout, selectors.EVENT_READ)
            while True:
                if wait.select(timeout=1):
                    data = os.read(journal.stdout.fileno(), 65536)
                    if not data:
                        sys.exit("journalctl si e' fermato")  # systemd starts us again
                    *lines, rest = (rest + data).split(b"\n")
                    for line in lines:
                        scans.add(line.decode("utf-8", "replace"), time.monotonic())
                write(log, scans.finished(time.monotonic()))
    finally:
        write(log, scans.finished(time.monotonic(), final=True))
        journal.terminate()
        journal.wait()


if __name__ == "__main__":
    args = sys.argv[1:]
    if args[:1] == ["--ports"]:
        ports_command(args[1] if len(args) > 1 else CONF)  # optional file, for tests and the PC
    else:
        main()
