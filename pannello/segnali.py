"""Slower signs that one reading of the log can show (used by pannello.py)."""

from datetime import datetime, timedelta, timezone

FULL = 5000  # a log reading this long may have been cut
SLOW_ATTEMPTS, SLOW_HOURS, SLOW_DAYS = 5, 3, 7
STYLE_MIN = 5  # passwords (or users) needed to call a style
ALIAS_MAX = 5
SILENT_DAYS = 7
AHEAD = timedelta(minutes=5)
ATTACK_TOOLS = ("hydra", "nmap", "impacket", "medusa", "ncrack")  # how the tool's name starts
# Looking for the PC. Not "Nome in rete": Windows asks for a name before opening any shared folder.
SEARCH_SERVICES = {"Porta 135", "Scansione di porte"}
PATH_WINDOW = timedelta(hours=1)  # a login this soon after a search: one path


def signal_tool(tool):
    """True when the client named a tool made for attacks. Guesses ("forse Impacket",
    "libssh (spesso Hydra)") do not count: ordinary apps look the same."""
    return isinstance(tool, str) and tool.lower().startswith(ATTACK_TOOLS)


def aware(when):
    """Datetime in UTC when it has no zone."""
    return when if when.tzinfo else when.replace(tzinfo=timezone.utc)


def signal_time(text):
    """ISO time as a datetime, or None when unreadable."""
    if not isinstance(text, str):
        return None
    try:
        return aware(datetime.fromisoformat(text.replace("Z", "+00:00")))
    except ValueError:
        return None


def signal_slow(attempts, automatic):
    """Time of the last attempt when it is patient: many attempts over many hours, no burst."""
    if automatic is not None or len(attempts) < SLOW_ATTEMPTS:
        return None
    latest = max(attempts)
    window = [when for when, _ in attempts if latest[0] - when <= timedelta(days=SLOW_DAYS)]
    hours = {when.replace(minute=0, second=0, microsecond=0) for when in window}
    if len(window) >= SLOW_ATTEMPTS and len(hours) >= SLOW_HOURS:
        return latest[1]
    return None


def signal_style(pair):
    """'one-user' or 'one-password' from the users and passwords of a source's attempts."""
    if pair is None:
        return None
    users, passwords = pair
    if len(users) == 1 and len(passwords) >= STYLE_MIN:
        return "one-user"
    if len(passwords) == 1 and len(users) >= STYLE_MIN:
        return "one-password"
    return None


def add_signals(rows, sources, now):
    """rows: newest first, as made by pannello.parse_events. Adds keys to each
    entry of `sources`; returns {"full": bool, "ahead": bool} for the page."""
    attempts = {}  # source -> [(time, text)] of its alto events
    people = {}  # source -> (users, passwords) used in its attempts
    devices = {}  # source -> computer names it used (lower case)
    owners = {}  # computer name -> sources that used it
    last = {}  # source -> time of the previous event (oldest first)
    returned = {}  # source -> whole silent days before its latest activity
    tools = {}  # source -> first attack tool its client named
    searched = {}  # source -> time of its latest search for the PC (see SEARCH_SERVICES)
    paths = {}  # source -> time of its latest login soon after a search
    ahead = False
    limit = aware(now) + AHEAD
    for row in reversed(rows):  # oldest first
        if not isinstance(row, dict):
            continue
        source = row.get("source")
        if not isinstance(source, str) or source not in sources:
            continue
        when = signal_time(row.get("time"))
        alto = row.get("level") == "alto"
        if signal_tool(row.get("tool")):
            tools.setdefault(source, row["tool"])
        if when is not None:
            ahead = ahead or when > limit
            gap = when - last.get(source, when)
            if gap >= timedelta(days=SILENT_DAYS):
                returned[source] = gap.days
            last[source] = when
            if alto:
                attempts.setdefault(source, []).append((when, row["time"]))
                if source in searched and timedelta(0) <= when - searched[source] <= PATH_WINDOW:
                    paths[source] = row["time"]
            if row.get("service") in SEARCH_SERVICES:
                searched[source] = when
        password = row.get("password")
        if alto and isinstance(password, str) and password:
            users, passwords = people.setdefault(source, (set(), set()))
            user = row.get("user")
            if isinstance(user, str) and user:
                users.add(user)
            passwords.add(password)
        device = row.get("device")
        if isinstance(device, str) and device.strip():
            name = device.strip().lower()
            devices.setdefault(source, set()).add(name)
            owners.setdefault(name, set()).add(source)
    # Only the first ALIAS_MAX + 1 of each computer name can reach the first ALIAS_MAX aliases.
    first = {name: sorted(group)[: ALIAS_MAX + 1] for name, group in owners.items()}
    for source, stat in sources.items():
        others = set()
        for name in devices.get(source, ()):
            others.update(first[name])
        others.discard(source)
        stat["slow"] = signal_slow(attempts.get(source, []), stat.get("automatic"))
        stat["style"] = signal_style(people.get(source))
        stat["aliases"] = sorted(others)[:ALIAS_MAX]
        stat["returned"] = returned.get(source)
        stat["tool"] = tools.get(source)
        stat["path"] = paths.get(source)
    return {"full": len(rows) >= FULL, "ahead": ahead}
