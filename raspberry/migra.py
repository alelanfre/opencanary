#!/usr/bin/env python3
"""Moves the honeypot configuration to the new modules (winssh, winrpc, winnbt, windo, winnames, winrdp, winsmb).

Usage: python3 migra.py CONF            change CONF, keep a dated copy beside it
       python3 migra.py --mostra CONF   print the result, change nothing
       python3 migra.py --porte CONF    print "name proto port" for the enabled modules
Exit code 1 if the file cannot be used: then it is not touched.
Standard library only: it runs before any package is installed.
"""

import json
import os
import re
import shutil
import stat
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
TEMPLATE = os.path.join(HERE, "opencanary.conf")
MAX_SIZE = 1_000_000

# New module -> old module whose settings it takes over (None: new from the start).
REPLACES = {
    "winssh": "ssh",
    "winrpc": "tcpbanner_1",
    "winnbt": "tcpbanner_2",
    "windo": None,
    "winnames": None,
    "winrdp": "rdp",
    "winsmb": "tcpbanner_3",
}
# These two came earlier: a file may already have them, beside an old module that the user keeps.
EARLIER = {"winrdp", "winsmb"}
# Old modules replaced by the new ones: they must stay off.
OLD_OFF = ["ssh", "tcpbanner_1", "tcpbanner_2"]
# Modules that listen on UDP (the others are TCP).
UDP = {"llmnr", "ntp", "sip", "snmp", "tftp", "winnames"}
UDP_KEYS = ("nbns_port", "llmnr_port")
BANNER = re.compile(r"tcpbanner_(\d+)\.enabled")


class ConfigError(Exception):
    """The file cannot be used: nothing is written."""


def check(conf):
    if not isinstance(conf, dict):
        raise ConfigError("la configurazione deve essere un oggetto JSON")
    for key, value in conf.items():
        if key.endswith(".enabled") and not isinstance(value, bool):
            raise ConfigError(f"{key} deve essere true o false")
        if key.endswith("port") and (
            isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535
        ):
            raise ConfigError(f"{key} deve essere un numero di porta")
    return conf


def load(path):
    try:
        if os.path.getsize(path) > MAX_SIZE:
            raise ConfigError("il file e' troppo grande")
        with open(path, encoding="utf-8") as f:
            conf = json.load(f)
    except OSError as e:
        raise ConfigError(f"file non leggibile ({e.strerror})")
    except ValueError:
        raise ConfigError("il file non e' JSON valido")
    return check(conf)


def migrate(conf, template):
    """Return (new config, changes in plain Italian). The input dict is not modified."""
    new = dict(conf)
    changes = []
    old_off = list(OLD_OFF)
    added = {m for m in REPLACES if m + ".enabled" not in conf}
    for module, old in REPLACES.items():
        if module in EARLIER and old is not None:
            # A banner on another port is a choice of the user, not the old file sharing.
            same = old == "rdp" or conf.get(old + ".port") == template[module + ".port"]
            if module in added and same:
                old_off.append(old)
            else:
                old = None
        for key, default in template.items():
            if not key.startswith(module + ".") or key in new:
                continue
            if key == module + ".port" and new.get(module + ".enabled") is False and module not in added:
                continue  # left out by one_port_each(): the module is off anyway
            value = default
            if old is not None:
                suffix = key[len(module) + 1:]
                if old + "." + suffix in conf:
                    value = conf[old + "." + suffix]
                    # The old banner only ran when the generic tcpbanner module was on.
                    if suffix == "enabled" and old.startswith("tcpbanner_") \
                            and conf.get("tcpbanner.enabled") is not True:
                        value = False
            new[key] = value
            changes.append(f"{key} = {json.dumps(value)}")
    for old in old_off:
        if new.get(old + ".enabled") is True:
            new[old + ".enabled"] = False
            changes.append(f"{old} spento: al suo posto c'e' il modulo nuovo")
    banners_in_use = [k for k in new if BANNER.fullmatch(k) and k not in ("tcpbanner_1.enabled", "tcpbanner_2.enabled")]
    if new.get("tcpbanner.enabled") is True and not any(new[k] is True for k in banners_in_use):
        new["tcpbanner.enabled"] = False
        changes.append("tcpbanner spento: non serve piu'")
    # A new module never shares a port with another: if it would, it stays off.
    for module in REPLACES:
        if module in EARLIER and module not in added:
            continue
        if new.get(module + ".enabled") is True and conflicts_with(new, module):
            new[module + ".enabled"] = False
            changes.append(f"{module} spento: la sua porta e' gia' usata da un altro modulo")
    changes += one_port_each(new)
    clash = conflicts(new)
    if clash:
        text = "; ".join(f"{proto} {port}: {', '.join(names)}" for (proto, port), names in clash.items())
        raise ConfigError(f"due moduli accesi sulla stessa porta ({text})")
    return new, changes


def one_port_each(conf):
    """OpenCanary does not start if two "*.port" settings are equal, even for modules that are
    off and even when one is UDP. Drops those of modules that are off; returns the changes."""
    users = {}
    for key, value in conf.items():
        if key.endswith(".port"):
            users.setdefault(value, []).append(key[:-len(".port")])
    changes = []
    for port, names in users.items():
        on = [n for n in names if conf.get(n + ".enabled") is True]
        if len(on) > 1:
            raise ConfigError(f"due moduli accesi sulla stessa porta ({port}: {', '.join(on)})")
        # All off: a new module keeps its own.
        keep = on[0] if on else next((n for n in names if n in REPLACES), names[0])
        for name in names:
            if name != keep:
                del conf[name + ".port"]
                changes.append(f"{name}.port tolta: il modulo e' spento e la porta {port} e' di {keep}")
    return changes


def ports_of(conf):
    """List of (proto, port, module) for the enabled modules, as they are in conf."""
    found = []
    for key, value in conf.items():
        if not key.endswith(".enabled") or value is not True:
            continue
        if BANNER.fullmatch(key) and conf.get("tcpbanner.enabled") is not True:
            continue  # it only runs when the generic module is on
        name = key[:-len(".enabled")]
        if name + ".port" in conf:
            found.append(("udp" if name in UDP else "tcp", conf[name + ".port"], name))
        for suffix in UDP_KEYS:
            if name + "." + suffix in conf:
                found.append(("udp", conf[name + "." + suffix], name))
    return found


def conflicts(conf):
    seen = {}
    for proto, port, name in ports_of(conf):
        seen.setdefault((proto, port), []).append(name)
    return {k: v for k, v in seen.items() if len(v) > 1}


def conflicts_with(conf, module):
    return any(module in names for names in conflicts(conf).values())


def save(path, conf):
    """Write conf atomically, after a dated copy of the old file. Returns the copy's name."""
    st = os.stat(path)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    backup = f"{path}.{stamp}.bak"
    n = 1
    while os.path.exists(backup):
        n += 1
        backup = f"{path}.{stamp}-{n}.bak"
    shutil.copy2(path, backup)
    keep_owner(backup, st)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(path)), prefix=".migra-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(conf, f, indent=4)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        keep_owner(tmp, st)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return backup


def keep_owner(path, st):
    os.chmod(path, stat.S_IMODE(st.st_mode))
    if hasattr(os, "chown"):  # not on Windows, where the tests run
        os.chown(path, st.st_uid, st.st_gid)


def main(argv):
    args = argv[1:]
    mode = "scrivi"
    if args and args[0] in ("--mostra", "--porte"):
        mode = args.pop(0)
    if len(args) != 1:
        print("Uso: python3 migra.py [--mostra | --porte] CONF", file=sys.stderr)
        return 2
    path = args[0]
    try:
        conf = load(path)
        if mode == "--porte":
            for proto, port, name in ports_of(conf):
                print(name, proto, port)
            return 0
        template = load(TEMPLATE)
        new, changes = migrate(conf, template)
        if mode == "--mostra":
            print(json.dumps(new, indent=4))
            return 0
        if not changes:
            print("Nessuna modifica: la configurazione e' gia' aggiornata.")
            return 0
        backup = save(path, new)
    except ConfigError as e:
        print(f"Errore: {e}. Il file {path} non e' stato toccato.", file=sys.stderr)
        return 1
    except OSError as e:
        print(f"Errore: impossibile scrivere {path} ({e.strerror}).", file=sys.stderr)
        return 1
    print(f"Copia di sicurezza: {backup}")
    for line in changes:
        print(f"- {line}")
    print("Configurazione aggiornata ai moduli nuovi.")
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(newline="\n")  # LF also on Windows, for the shell scripts
    sys.exit(main(sys.argv))
