"""Name the tool behind a connection, from what it says. Pure logic.

Each function returns a short Italian label, or None when nothing is
recognised. Labels are fixed strings from this file. The inputs come from
an attacker: they are cut before they are read, and nothing here raises.
"""

import re
import struct

MAX_BYTES = 512
MAX_TEXT = 256
NTLM = b"NTLMSSP\0"

# SSH client identification, first word after "SSH-2.0-" (lowercase).
SSH_TOOLS = {
    "libssh": "libssh (spesso Hydra)",
    "libssh2": "libssh2",
    "paramiko": "Paramiko",
    "putty": "PuTTY",
    "openssh": "OpenSSH (ssh del sistema)",
    "go": "Go",
    "asyncssh": "AsyncSSH",
    "jsch": "JSCH",
    "winscp": "WinSCP",
}

# Words that show up in SMB bytes (case ignored, ASCII or UTF-16).
SMB_TOOLS = (("samba", "smbclient (Samba)"), ("nmap", "Nmap"))

# Words in the RDP cookie "mstshash=" (case ignored).
RDP_TOOLS = (
    ("hydra", "Hydra"),
    ("medusa", "Medusa"),
    ("ncrack", "Ncrack"),
    ("nmap", "Nmap"),
    ("impacket", "Impacket"),
)

DIALECTS = {0x311: "3.1.1", 0x302: "3.0.2", 0x300: "3.0", 0x210: "2.1",
            0x202: "2.0.2", 0x2FF: "2.???"}


def _text(value):
    if isinstance(value, bytes):
        value = value[:MAX_BYTES].decode("latin-1")
    if not isinstance(value, str):
        return ""
    return value[:MAX_TEXT]


def _mentions(data, word):
    low = bytes(data)[:MAX_BYTES].lower()
    return word.encode() in low or word.encode("utf-16-le") in low


def _authenticate(token):
    """(major, minor, build, workstation) of an NTLM type 3 message, or None.
    Major, minor and build are None when the client sent no version."""
    if not token or len(token) < 64 or bytes(token[:8]) != NTLM:
        return None
    if struct.unpack_from("<I", token, 8)[0] != 3:
        return None
    length, _, offset = struct.unpack_from("<HHI", token, 44)
    workstation = bytes(token[offset : offset + length])
    if struct.unpack_from("<I", token, 60)[0] & 0x02000000 and len(token) >= 72:
        major, minor = token[64], token[65]
        build = struct.unpack_from("<H", token, 66)[0]
    else:
        major = minor = build = None
    return major, minor, build, workstation


def _impacket_guess(token):
    info = _authenticate(token)
    if info is None:
        return None
    major, minor, build, workstation = info
    no_version = major is None or not (major or minor or build)
    if no_version and not workstation:
        return "forse Impacket"
    return None


def _windows_version(token):
    info = _authenticate(token)
    if info is None:
        return None
    major, minor, build, _ = info
    if major != 10 or minor != 0 or not build or build < 10240:
        return None
    name = "Windows 11" if build >= 22000 else "Windows 10"
    return f"{name} ({build})"


def ssh_client(version):
    """Client name from its SSH identification string, e.g. SSH-2.0-libssh_0.9."""
    text = _text(version)
    if not text.startswith("SSH-"):
        return None
    ident = text.split("-", 2)[-1]
    word = re.split(r"[-_ .]", ident, maxsplit=1)[0].lower()
    return SSH_TOOLS.get(word)


def smb_client(ntlm_token, dialects, first_message):
    """Client name from the SMB bytes, or from the NTLM login: a tool, a
    guess of Impacket, or the Windows version the client declares.
    `dialects` is kept for the contract and not used yet."""
    first = bytes(first_message or b"")
    for word, name in SMB_TOOLS:
        if _mentions(first, word):
            return name
        if ntlm_token and _mentions(ntlm_token, word):
            return name
    if not ntlm_token:
        return None
    return _impacket_guess(ntlm_token) or _windows_version(ntlm_token)


def rdp_client(cookie_user, protocols, ntlm_token):
    """Tool named in the RDP cookie, or an Impacket guess from the login.
    `protocols` is not used here: see rdp_protocols()."""
    user = _text(cookie_user).lower()
    for word, name in RDP_TOOLS:
        if word in user:
            return name
    return _impacket_guess(ntlm_token) if ntlm_token else None


def rdp_protocols(protocols):
    """What the RDP client asked for: old RDP, TLS or NLA. None if unknown."""
    if protocols is None:
        return None
    if protocols & 0x0A:
        return "NLA"
    if protocols & 0x01:
        return "TLS"
    return "RDP vecchio"


def dialect_name(code):
    """SMB dialect as text, e.g. 3.1.1; empty string if unknown."""
    return DIALECTS.get(code, "")
