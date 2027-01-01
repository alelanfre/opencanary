"""Turns the firewall notes about closed ports into port-scan events.

Started by canary-scansioni.service (see scansioni.sh). Reads the kernel log
from journalctl, writes one JSON line per scan. Standard library only.
"""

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
PREFIX = "canary-porta "  # the same text is in the firewall rule
LOGTYPE = 99010
NOTE = re.compile(re.escape(PREFIX) + r".*?\bSRC=([0-9a-fA-F.:]+) .*?\bPROTO=TCP .*?\bDPT=(\d+)\b")
MIN_PORTS = 3  # fewer closed ports are normal in a home network
QUIET, LONGEST = 5, 30  # seconds: a scan ends when it pauses, or is told in parts
FORGET = 300  # a few ports this far apart are not a scan
MAX_SOURCES, MAX_PORTS, MAX_LISTED = 256, 1024, 50


def open_ports(conf):
    """Ports of the honeypot: it already records who touches them."""
    if not isinstance(conf, dict):
        raise ValueError("configurazione non valida")
    ports = (conf.get(key[: -len("enabled")] + "port") for key, on in conf.items() if key.endswith(".enabled") and on is True)
    return sorted({p for p in ports if type(p) is int and 0 < p < 65536})  # bool is not a port


class Scans:
    def __init__(self):
        self.sources = {}  # address -> [ports, first time, last time]

    def add(self, line, now):
        note = NOTE.search(line)
        if not note:
            return
        source, port = note[1], int(note[2])
        if source not in self.sources and len(self.sources) >= MAX_SOURCES and not self.make_room():
            return  # the table is full of real scans: forged addresses must not fill the memory
        state = self.sources.setdefault(source, [set(), now, now])
        if len(state[0]) < MAX_PORTS:
            state[0].add(port)
        state[2] = now

    def make_room(self):
        """Forgets the oldest source that is not a scan yet; False if there is none."""
        for source, (ports, _, _) in self.sources.items():
            if len(ports) < MIN_PORTS:
                del self.sources[source]
                return True
        return False

    def finished(self, now, final=False):
        """Events ready to be written: (address, ports, seconds). final: write every open scan."""
        ready = []
        for source, (ports, first, last) in list(self.sources.items()):
            if len(ports) >= MIN_PORTS:
                if final or now - last >= QUIET or now - first >= LONGEST:
                    ready.append((source, sorted(ports), int(last - first)))
                    del self.sources[source]
            elif now - first >= FORGET:
                del self.sources[source]
        return ready


def event(source, ports, seconds, when):
    return json.dumps(
        {
            "logtype": LOGTYPE,
            "utc_time": when.strftime("%Y-%m-%d %H:%M:%S.%f"),
            "src_host": source,
            "src_port": -1,
            "dst_port": -1,
            "logdata": {"PORTS": ports[:MAX_LISTED], "COUNT": len(ports), "SECONDS": seconds},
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


def write(log, ready):
    for source, ports, seconds in ready:
        log.info(event(source, ports, seconds, datetime.now(timezone.utc)))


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
    if "--ports" in sys.argv:
        ports_command(CONF)
    else:
        main()
