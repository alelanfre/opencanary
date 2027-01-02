"""Fake board output for the demonstration mode of the panel (no board needed).

Every name and address here is invented: private addresses and generic names.
"""

import json
import random
from datetime import timedelta

BOARD = "192.168.1.60"
ROUTER = "192.168.1.1"
OWNER = "192.168.1.50"  # the PC that runs the panel
ATTACKER = "192.168.1.73"
OTHER = "192.168.1.80"
SLOW = "192.168.1.91"  # the device that tries passwords now and then
RETURNED = "192.168.1.95"  # the PC that comes back after 12 days silent
RETURNED_2 = "192.168.1.96"  # the same PC name, from a second address


def stamp(now, seconds_ago):
    return (now - timedelta(seconds=seconds_ago)).strftime("%Y-%m-%d %H:%M:%S.%f")


def event(now, seconds_ago, kind, src, port, src_port=40000, **data):
    return json.dumps(
        {
            "logtype": kind,
            "utc_time": stamp(now, seconds_ago),
            "src_host": src,
            "src_port": src_port,
            "dst_port": port,
            "logdata": data,
        }
    )


def board(lines, service="active"):
    head = f"@@service {service}\n@@ip {BOARD}\n@@router {ROUTER}\n@@log\n"
    return head + "".join(line + "\n" for line in lines)


def owner_events(now):
    return [
        event(now, 7200, 18001, OWNER, 135),
        event(now, 5400, 18001, OWNER, 139),
        event(now, 1800, 99000, OWNER, 445, src_port=51000),
    ]


def tranquillo(now):
    return board(owner_events(now))


def router(now):
    lines = [event(now, s, 18001, ROUTER, p) for s, p in ((600, 139), (590, 445), (420, 139), (410, 445))]
    return board(lines + owner_events(now))


def attacco(now):
    lines = [event(now, s, 18001, ROUTER, p) for s, p in ((900, 139), (880, 445))]
    # five services in 40 seconds
    for seconds, port in ((300, 21), (290, 23), (280, 135), (270, 445), (260, 3306)):
        lines.append(event(now, seconds, 18001, ATTACKER, port))
    # 40 SSH passwords in about 2 minutes, on one connection
    lines.append(event(now, 240, 4000, ATTACKER, 22, src_port=52000))
    lines.append(event(now, 239, 4001, ATTACKER, 22, src_port=52000, REMOTEVERSION="SSH-2.0-libssh"))
    for i in range(40):
        user, password = "root", f"pass{i:02}"
        if i == 0:
            user = "<img src=x onerror=alert(1)>"
        if i == 1:
            user = "u" * 300
        if i == 2:
            password = ""
        lines.append(
            event(now, 238 - 3 * i, 4002, ATTACKER, 22, src_port=52000, USERNAME=user, PASSWORD=password)
        )
    # three file-share logins and two remote desktop logins
    lines.append(event(now, 110, 99000, ATTACKER, 445, src_port=52100))
    for seconds, user in ((100, "admin"), (90, "ospite"), (80, "backup")):
        lines.append(
            event(now, seconds, 99001, ATTACKER, 445, src_port=52100,
                  USERNAME=user, DOMAIN="", WORKSTATION="PC-SCONOSCIUTO")
        )
    lines.append(event(now, 70, 99002, ATTACKER, 3389, src_port=52200))
    lines.append(event(now, 65, 99003, ATTACKER, 3389, src_port=52200,
                       USERNAME="administrator", WORKSTATION="PC-SCONOSCIUTO"))
    lines.append(event(now, 50, 99003, ATTACKER, 3389, src_port=52200,
                       USERNAME="ospite", WORKSTATION="PC-SCONOSCIUTO"))
    # another unknown device, only the file share, about a day ago
    lines.append(event(now, 26 * 3600, 18001, OTHER, 445))
    return board(lines)


def molti(now):
    rng = random.Random(1)
    devices = [f"192.168.1.{n}" for n in (1, 50, 60, 71, 72, 73, 74, 75, 80, 88, 100, 120)]
    users = ["admin", "root", "utente", "ospite", "test"]
    words = ["123456", "password", "admin", "letmein", "", "qwerty"]
    lines = []
    for _ in range(5000):
        src = rng.choice(devices)
        ago = rng.randint(0, 30 * 24 * 3600)
        src_port = rng.randint(1024, 65000)
        roll = rng.random()
        if roll < 0.4:
            port = rng.choice([21, 22, 80, 135, 139, 445, 3389, 8080])
            lines.append(event(now, ago, 18001, src, port, src_port))
        elif roll < 0.6:
            lines.append(event(now, ago, 3001, src, 80, src_port,
                               USERNAME=rng.choice(users), PASSWORD=rng.choice(words)))
        elif roll < 0.8:
            lines.append(event(now, ago, 4002, src, 22, src_port,
                               USERNAME=rng.choice(users), PASSWORD=rng.choice(words)))
        elif roll < 0.9:
            lines.append(event(now, ago, 99001, src, 445, src_port,
                               USERNAME=rng.choice(users), DOMAIN="", WORKSTATION="PC-DEMO"))
        else:
            lines.append(event(now, ago, 14001, src, 3389, src_port, USERNAME=rng.choice(users)))
    return board(lines)


def settimane(now):
    # About 200 events over 20 days: empty days, one busy day, more in the evening.
    rng = random.Random(7)
    devices = [f"192.168.1.{n}" for n in (20, 33, 50, 60, 73, 88, 101)]
    midnight = now.replace(hour=0, minute=0, second=0, microsecond=0)
    now_of_day = int((now - midnight).total_seconds())
    lines = []
    for days_ago in range(1, 21):
        if days_ago in (5, 9, 16):
            continue  # empty days
        count = rng.randint(6, 12) + (50 if days_ago == 12 else 0)  # the busy day
        for _ in range(count):
            if rng.random() < 0.6:
                clock = rng.randint(18 * 3600, 23 * 3600 + 3599)  # evening
            else:
                clock = rng.randint(8 * 3600, 17 * 3600 + 3599)
            ago = now_of_day + days_ago * 86400 - clock
            src = rng.choice(devices)
            roll = rng.random()
            if roll < 0.5:
                lines.append(event(now, ago, 18001, src, rng.choice([21, 22, 80, 135, 139, 445, 3389])))
            elif roll < 0.8:
                lines.append(event(now, ago, 3001, src, 80,
                                   USERNAME=rng.choice(["admin", "utente", "ospite"]),
                                   PASSWORD=rng.choice(["123456", "password", ""])))
            else:
                lines.append(event(now, ago, 99001, src, 445,
                                   USERNAME=rng.choice(["admin", "utente"]), DOMAIN="", WORKSTATION="PC-DEMO"))
    return board(lines)


def scansione(now):
    # one device probing many ports in one go
    return board(owner_events(now) + [event(now, 300, 99010, ATTACKER, -1, PORTS=[21, 23, 25, 80, 110, 143, 443, 993, 3306, 5900, 8080, 8443], COUNT=60)])


def strumenti(now):
    # every kind of event added for the tools and the new services; all names invented
    tool = "192.168.1.74"  # looks for the PC, then tries a key and a password
    hidden = "192.168.1.76"  # a hidden scan and a UDP scan
    smb = "192.168.1.77"  # a share probe with an old-protocol tool
    windows = "192.168.1.78"  # a login with a tool, and a remote desktop try
    fingerprint = "SHA256:DEMOdemoDEMOdemoDEMOdemoDEMOdemoDEMOdemo000"
    lines = owner_events(now) + [
        event(now, 3300, 99005, tool, 135, src_port=52010, ACTION="elenco", INTERFACE="e1af8308-5d1f-11c9-91a4-08002b14a0fa"),
        event(now, 3000, 4000, tool, 22, src_port=52020),
        event(now, 2999, 4001, tool, 22, src_port=52020, REMOTEVERSION="SSH-2.0-libssh_0.9", CLIENT="libssh (spesso Hydra)"),
        event(now, 2990, 99004, tool, 22, src_port=52020, USERNAME="root", KEYTYPE="ssh-ed25519", FINGERPRINT=fingerprint, REMOTEVERSION="SSH-2.0-libssh_0.9"),
        event(now, 1500, 99006, windows, 139, src_port=52300, CALLED="*SMBSERVER", CALLING="PC-DEMO"),
        event(now, 1200, 99007, windows, 137, PROTOCOL="NetBIOS", QUERY="DESKTOP-TEST000", TYPE="nome"),
        event(now, 1100, 99007, windows, 5355, PROTOCOL="LLMNR", QUERY="DESKTOP-TEST000", TYPE="indirizzo"),
        event(now, 900, 99009, windows, 7680, src_port=52301),
        event(now, 800, 99000, smb, 445, src_port=52500),
        event(now, 799, 99008, smb, 445, src_port=52500, ACTION="SMB1", CLIENT="Nmap"),
        event(now, 700, 99010, hidden, -1, PORTS=[21, 22, 80, 443], COUNT=4, KIND="nascosta"),
        event(now, 600, 99010, hidden, -1, PORTS=[53, 123, 161], COUNT=12, KIND="udp"),
        event(now, 500, 99001, windows, 445, src_port=52600, USERNAME="utente", DOMAIN="", WORKSTATION="DESKTOP-TEST000", CLIENT="Impacket", DIALECT="3.1.1"),
        event(now, 480, 99003, windows, 3389, src_port=52700, USERNAME="admin", WORKSTATION="DESKTOP-TEST000", CLIENT="Hydra"),
    ]
    return board(lines)


def vuoto(now):
    return board([])


def scollegata(now):
    return ""


def autorizzazione(now):
    return f"@@service active\n@@ip {BOARD}\n@@router {ROUTER}\n@@denied\n"


def usb(now):
    return ""  # the board did not answer: the state comes from STATES


def senza_adb(now):
    return ""  # no adb program: the state comes from STATES


def lento(now):
    # an unknown device tries two SSH passwords every 3 to 5 hours, for 4 days
    rng = random.Random(176)
    lines = owner_events(now)
    ago, port = 4 * 86400 - 1800, 50000
    while ago > 600:
        port += 1
        lines.append(event(now, ago, 4001, SLOW, 22, src_port=port, REMOTEVERSION="SSH-2.0-OpenSSH_8.9"))
        for step in (1, 2):
            lines.append(event(now, ago - step, 4002, SLOW, 22, src_port=port,
                               USERNAME=rng.choice(["root", "admin"]),
                               PASSWORD=rng.choice(["123456", "admin123", "Benvenuto1", "letmein"])))
        ago -= rng.randint(3 * 3600, 5 * 3600)
    return board(lines)


def rientro(now):
    # a PC silent for 12 days comes back, and the same name comes from a second address
    lines = [
        event(now, 14 * 86400, 99000, RETURNED, 445, src_port=51000),
        event(now, 14 * 86400 - 60, 99001, RETURNED, 445, src_port=51000,
              USERNAME="utente", DOMAIN="", WORKSTATION="PC-SCONOSCIUTO"),
        event(now, 2 * 86400 - 60, 99000, RETURNED, 445, src_port=51100),
        event(now, 2 * 86400 - 90, 99001, RETURNED, 445, src_port=51100,
              USERNAME="admin", DOMAIN="", WORKSTATION="PC-SCONOSCIUTO"),
        event(now, 3600, 99000, RETURNED_2, 445, src_port=51200),
        event(now, 3500, 99001, RETURNED_2, 445, src_port=51200,
              USERNAME="admin", DOMAIN="", WORKSTATION="PC-SCONOSCIUTO"),
    ]
    return board(lines + owner_events(now))


def ostile(now):
    # text from strangers must show as plain text, and bad fields must not break the page
    names = ["<img src=x onerror=alert(1)>", '"><script>x</script>', "O'Brien", "\u202eadmin",
             "=CMD('calc')", "+1+1", "@SUM(1)", "riga 1\nriga 2", "emoji 🙈", "", "a" * 300]
    lines = owner_events(now)
    for i, name in enumerate(names):
        lines.append(event(now, 600 + i * 60, 4002, ATTACKER, 22, src_port=60000 + i,
                           USERNAME=name, PASSWORD=name[::-1]))
    lines.append(event(now, 900, 99001, ATTACKER, 445, src_port=60100,
                       USERNAME=None, DOMAIN=["a", "b"], WORKSTATION=12345))
    lines.append(event(now, 800, 3001, ATTACKER, 80, src_port=60200,
                       USERNAME=True, PASSWORD=3.5, USERAGENT='=HYPERLINK("x")'))
    lines.append(event(now, 700, 4001, ATTACKER, 22, src_port=60300, REMOTEVERSION='"; cmd /c del *'))
    lines.append(json.dumps({"logtype": 18001, "utc_time": "ieri sera", "src_host": ATTACKER,
                             "src_port": 60400, "dst_port": 21, "logdata": {}}))
    lines.append(json.dumps({"logtype": 18001, "utc_time": 12345, "src_host": ATTACKER,
                             "src_port": 60401, "dst_port": 23, "logdata": "non un oggetto"}))
    lines.append(json.dumps({"logtype": "18001", "utc_time": stamp(now, 500), "src_host": ATTACKER,
                             "src_port": "60402", "dst_port": "21", "logdata": [1, 2]}))
    lines.append('{"logtype": 18001, "utc_')  # line cut by log rotation
    lines.append("[1, 2]")
    return board(lines)


def spento(now):
    # the log can be read, but the honeypot service is stopped
    return board(owner_events(now) + [event(now, 3600, 18001, ATTACKER, 445)], service="inactive")


SCENES = {
    "tranquillo": tranquillo,
    "router": router,
    "attacco": attacco,
    "scansione": scansione,
    "molti": molti,
    "settimane": settimane,
    "vuoto": vuoto,
    "scollegata": scollegata,
    "autorizzazione": autorizzazione,
    "usb": usb,
    "senza-adb": senza_adb,
    "senza-wifi": senza_adb,
    "lento": lento,
    "rientro": rientro,
    "ostile": ostile,
    "spento": spento,
    "strumenti": strumenti,
}
STATES = {"usb": "unauthorized", "senza-adb": "no-adb", "senza-wifi": "no-wifi"}  # states the scene cannot show by itself


def output(scene, now):
    """The text the board would send for this scene; unknown names give 'attacco'."""
    return SCENES.get(scene, attacco)(now)
