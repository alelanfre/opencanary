"""Pure rules for the fake Windows OpenSSH server (see winssh_module.py).

Nothing here uses Twisted. Input comes from an attacker: malformed data
raises ValueError or struct.error, and the caller closes the connection.
"""

import base64
import hashlib
import random
import struct

try:
    import strumenti
except ImportError:  # the tool recognizer may be missing
    strumenti = None

VERSION = "SSH-2.0-OpenSSH_for_Windows_9.5"
MAX_IDENT = 255  # RFC 4253: version line, CRLF included
MAX_TRIES = 6  # login requests allowed before the disconnect
PER_ADDRESS = 10  # connections allowed from one address
LOGIN_GRACE = 120  # seconds to log in
IDLE_TIMEOUT = 120
MAX_DURATION = 120
TEXT_LIMIT = 256  # attacker text is cut before it is logged
WAIT, OK, BAD = "wait", "ok", "bad"

MSG_USERAUTH_FAILURE = 51
MSG_USERAUTH_INFO_REQUEST = 60
MSG_USERAUTH_INFO_RESPONSE = 61

# Same order as OpenSSH 9.5. Only what the Twisted transport really does.
KEX = [
    b"curve25519-sha256",
    b"curve25519-sha256@libssh.org",
    b"ecdh-sha2-nistp256",
    b"ecdh-sha2-nistp384",
    b"ecdh-sha2-nistp521",
    b"diffie-hellman-group-exchange-sha256",
]
CIPHERS = [b"aes128-ctr", b"aes192-ctr", b"aes256-ctr"]
MACS = [b"hmac-sha2-256", b"hmac-sha2-512"]
HOST_KEYS = [
    b"rsa-sha2-512",
    b"rsa-sha2-256",
    b"ecdsa-sha2-nistp256",
    b"ssh-ed25519",
]
AUTH = [b"publickey", b"password", b"keyboard-interactive"]
COMPRESSION = [b"none"]


def clip(text):
    """Cut text that came from the network before it goes in the log."""
    return text[:TEXT_LIMIT]


def ident_status(buf):
    """Say if the start of the stream is a usable SSH version line."""
    end = buf.find(b"\n")
    if end == -1:
        return BAD if len(buf) > MAX_IDENT else WAIT
    if end + 1 > MAX_IDENT:
        return BAD
    line = buf[:end].rstrip(b"\r")
    if not line.startswith(b"SSH-2.0-") or b"\x00" in line:
        return BAD
    return OK


def rejection_delay():
    """Seconds to wait before refusing a login: the same for any user."""
    return random.uniform(0.8, 1.6)


def ns(data):
    return struct.pack(">I", len(data)) + data


def key_type(blob):
    """Name of the key in a public key blob (its first string)."""
    if len(blob) < 4:
        raise ValueError("short key blob")
    size = struct.unpack(">I", blob[:4])[0]
    if size > 64 or len(blob) < 4 + size:
        raise ValueError("bad key blob")
    return blob[4 : 4 + size].decode("ascii")


def fingerprint(blob):
    """Fingerprint in the form ssh-keygen prints: SHA256:<base64, no =>."""
    digest = hashlib.sha256(blob).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


def info_request(prompt=b"Password: "):
    """Payload of MSG_USERAUTH_INFO_REQUEST asking one question, no echo."""
    return ns(b"") + ns(b"") + ns(b"") + struct.pack(">I", 1) + ns(prompt) + b"\x00"


def info_answer(payload):
    """The single answer inside MSG_USERAUTH_INFO_RESPONSE."""
    count = struct.unpack(">I", payload[:4])[0]
    if count != 1:
        raise ValueError("one answer expected")
    size = struct.unpack(">I", payload[4:8])[0]
    answer = payload[8 : 8 + size]
    if len(answer) != size:
        raise ValueError("answer cut short")
    return answer


def client_name(version):
    """Name of the SSH tool that sent this version line, or None."""
    if strumenti is None:
        return None
    try:
        name = strumenti.ssh_client(clip(version))
    except Exception:  # a recognizer bug must not close the login
        return None
    return name or None


class AddressLimit:
    """Open connections per address, so one host cannot take all slots."""

    def __init__(self, limit=PER_ADDRESS):
        self.limit = limit
        self.open = {}

    def take(self, host):
        count = self.open.get(host, 0)
        if count >= self.limit:
            return False
        self.open[host] = count + 1
        return True

    def give(self, host):
        count = self.open.get(host, 0) - 1
        if count > 0:
            self.open[host] = count
        else:
            self.open.pop(host, None)
