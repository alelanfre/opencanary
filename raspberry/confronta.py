"""Compares this honeypot with a real Windows 11 PC, probe by probe.

Usage: python confronta.py HOST                      (probes of ports 135, 139, 445, 7680)
       python confronta.py HOST --nome NOME          (name of the PC, if it is not found on 135)
       python confronta.py HOST --porte 135=21135,139=21139
       python confronta.py HOST --chiuse             (5 random closed ports must stay silent)

Prints "uguale", "diverso" or "non risponde" for each probe. Exit code 0 only if all match.
Answers are compared by kind, length and first bytes: names, addresses, ids and
times change from one run to another, so they are not compared byte by byte.
The length of ServerAlive2 is not compared: it depends on the name and addresses.
The reference is a real Windows 11 capture, already cleaned: names and addresses are placeholders.
"""

import argparse
import random
import re
import socket
import struct
import sys
from concurrent.futures import ThreadPoolExecutor

TIMEOUT = 2.0  # seconds to wait for an answer
CLOSED_TIMEOUT = 3.0  # closed ports: a refusal would come back at once
HEAD = 16  # bytes of an answer that must match, besides its length
EPM = "e1af8308-5d1f-11c9-91a4-08002b14a0fa"  # endpoint mapper v3.0
OXID = "99fcfec4-5260-101b-bbcb-00aa0021347a"  # ServerAlive2 v0.0
UNKNOWN = "12345678-1234-1234-1234-123456789012"
GET = b"GET / HTTP/1.0\r\n\r\n"
NEGOTIATE = (
    b"\xfeSMB"
    + struct.pack("<HHIHHIIQIIQ16x", 64, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0)
    + struct.pack("<HHHHI16sQ", 36, 1, 1, 0, 0, bytes(16), 0)
    + struct.pack("<H", 0x210)
)
LOOKUP_STUB = struct.pack("<IIII", 0, 0, 0, 0)[:16] + bytes(20) + struct.pack("<I", 4)
USED = {135, 139, 445, 7680}

NAME_RE = re.compile(rb"((?:[A-Z0-9-]\x00){3,15})\x00\x00")  # at least 3 letters: skips stray capitals

# Windows 11 answers from the cleaned capture: hex bytes, or the word for no data.
REFERENCE = {
    "bind epm": [
        "05000c03100000003c00000001000000d016d0160e37000004003133350000000100000000000000045d888aeb1cc9119fe808002b10486002000000",
    ],
    "bind epm 3 sintassi": [
        "05000c03100000006c00000001000000d016d0160f3700000400313335000000030000000200020000000000000000000000000000000000000000000000000033057171babe37498319b5dbef9ccc3601000000030003000000000000000000000000000000000000000000",
    ],
    "bind sconosciuta": [
        "05000c03100000003c00000001000000d016d01610370000040031333500000001000000020001000000000000000000000000000000000000000000",
    ],
    "ServerAlive2": [
        "05000c03100000003c00000001000000d016d0161137000004003133350000000100000000000000045d888aeb1cc9119fe808002b10486002000000",
        "0500020310000000d400000002000000bc0000000000000005000700000002005100000051003b0007004400450053004b0054004f0050002d00540045005300540030003000300000000700310030002e00390039002e00310030002e0031003000300000000700310030002e00390039002e00310030002e003100300000000700310030002e00390039002e00310030002e00310030003000000000000900ffff00001e00ffff00001000ffff00000a00ffff00001600ffff00001f00ffff00000e00ffff0000000000000000000000000000",
    ],
    "ept_lookup": [
        "05000c03100000003c00000001000000d016d0161237000004003133350000000100000000000000045d888aeb1cc9119fe808002b10486002000000",
        "050002031000000064020000020000004c0200000000000000000000a5649f7f32119947b7b4e95c9ccb523d04000000040000000000000004000000000000000000000000000000000000000100000000000000140000004e676320506f70204b6579205365727669636500000000000000000000000000000000000200000000000000140000004e676320506f70204b6579205365727669636500000000000000000000000000000000000300000000000000140000004e676320506f70204b6579205365727669636500000000000000000000000000000000000400000000000000140000004e676320506f70204b65792053657276696365004b0000004b000000050013000dae27a2515b82f241b4a91ac9557a101801000200000013000d045d888aeb1cc9119fe808002b10486002000200000001000b020000000100070200c2000100090400c0a80114004a0000004a000000040013000dae27a2515b82f241b4a91ac9557a101801000200000013000d045d888aeb1cc9119fe808002b10486002000200000001000c020000000100100a0073616d7373206c70630000005700000057000000040013000dae27a2515b82f241b4a91ac9557a101801000200000013000d045d888aeb1cc9119fe808002b10486002000200000001000c0200000001001017005369644b6579204c6f63616c20456e6420506f696e7400005200000052000000040013000dae27a2515b82f241b4a91ac9557a101801000200000013000d045d888aeb1cc9119fe808002b10486002000200000001000c02000000010010120070726f7465637465645f73746f7261676500000000000000",
    ],
    "opnum errato": [
        "05000c03100000003c00000001000000d016d0161337000004003133350000000100000000000000045d888aeb1cc9119fe808002b10486002000000",
        "0500032310000000200000000200000020000000000000000200011c00000000",
    ],
    "immondizia 135": [
        "silenzio",
    ],
    "139 *SMBSERVER": [
        "8300000182",
    ],
    "139 nome errato": [
        "8300000182",
    ],
    "139 immondizia": [
        "830000018f",
    ],
    "139 nome giusto": [
        "82000000",
        "000000aafe534d424000000000000000000001000100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000004100030010020000111111111111111111111111111111110300000000000100000001000000010030734f603b9add01000000000000000080002a0000000000602806062b0601050502a01e301ca01a3018060a2b06010401823702021e060a2b06010401823702020a",
    ],
    "139 nome 00": [
        "8300000180",
    ],
    "muta 7680": [
        "silenzio",
    ],
    "bind 7680": [
        "chiuso",
    ],
    "GET 7680": [
        "chiuso",
    ],
    "445": [
        "aperta",
    ],
}


def _uuid(text):
    import uuid

    return uuid.UUID(text).bytes_le


NDR = _uuid("8a885d04-1ceb-11c9-9fe8-08002b104860") + struct.pack("<I", 2)
NDR64 = _uuid("71710533-beba-4937-8319-b5dbef9ccc36") + struct.pack("<I", 1)
BTFN = _uuid("6cb71c2c-9812-4540-0300-000000000000") + struct.pack("<I", 1)


def bind(interface, major, minor, syntaxes=(NDR,)):
    contexts = b"".join(
        struct.pack("<HBB", i, 1, 0) + _uuid(interface) + struct.pack("<HH", major, minor) + syntax
        for i, syntax in enumerate(syntaxes)
    )
    body = struct.pack("<HHIB3x", 5840, 5840, 0, len(syntaxes)) + contexts
    return struct.pack("<BBBBIHHI", 5, 0, 11, 3, 0x10, 16 + len(body), 0, 1) + body


def request(operation, stub, call=2):
    body = struct.pack("<IHH", len(stub), 0, operation) + stub
    return struct.pack("<BBBBIHHI", 5, 0, 0, 3, 0x10, 16 + len(body), 0, call) + body


def _netbios(name, suffix):
    raw = name.ljust(15)[:15].encode() + bytes([suffix])
    return b"\x20" + b"".join(bytes([0x41 + (c >> 4), 0x41 + (c & 15)]) for c in raw) + b"\x00"


def session(called, suffix=0x20):
    """Session request to port 139 for `called`, as Windows sends it."""
    body = _netbios(called, suffix) + _netbios("TEST", 0)
    return struct.pack(">BBH", 0x81, 0, len(body)) + body


def frame(message):
    return struct.pack(">I", len(message)) + message


def probes(name):
    """(label, port, messages): what we send to the port, in order. None: only connect."""
    found = [
        ("bind epm", 135, [bind(EPM, 3, 0)]),
        ("bind epm 3 sintassi", 135, [bind(EPM, 3, 0, (NDR, NDR64, BTFN))]),
        ("bind sconosciuta", 135, [bind(UNKNOWN, 1, 0)]),
        ("ServerAlive2", 135, [bind(OXID, 0, 0), request(5, b"")]),
        ("ept_lookup", 135, [bind(EPM, 3, 0), request(2, LOOKUP_STUB)]),
        ("opnum errato", 135, [bind(EPM, 3, 0), request(99, b"")]),
        ("immondizia 135", 135, [GET]),
        ("139 *SMBSERVER", 139, [session("*SMBSERVER")]),
        ("139 nome errato", 139, [session("NONESISTE")]),
        ("139 immondizia", 139, [GET]),
    ]
    if name:
        found += [
            ("139 nome giusto", 139, [session(name), frame(NEGOTIATE)]),
            ("139 nome 00", 139, [session(name, 0)]),
        ]
    found += [
        ("muta 7680", 7680, []),
        ("bind 7680", 7680, [bind(EPM, 3, 0)]),
        ("GET 7680", 7680, [GET]),
        ("445", 445, None),
    ]
    return found


def read(sock):
    try:
        data = sock.recv(8192)
    except socket.timeout:
        return "silenzio"
    except ConnectionResetError:
        return "reset"
    return data if data else "chiuso"


def exchange(host, port, messages):
    """The answers to each message, or one word: 'non risponde', 'silenzio', 'chiuso' or 'reset'."""
    if messages is None:
        try:
            socket.create_connection((host, port), TIMEOUT).close()
            return ["aperta"]
        except OSError:
            return ["non risponde"]
    try:
        sock = socket.create_connection((host, port), TIMEOUT)
    except OSError:
        return ["non risponde"]
    out = []
    with sock:
        sock.settimeout(TIMEOUT)
        try:
            for message in messages or [b""]:
                if message:
                    sock.sendall(message)
                out.append(read(sock))
                if isinstance(out[-1], str):
                    break
        except OSError:
            out.append("reset")
    return out


def shape(answer, with_length=True):
    """What matters of one answer: its kind, and for data its length and first bytes."""
    if isinstance(answer, str):
        return answer
    if not with_length:  # only the RPC header: its length field depends on the name
        return ("dati", None, answer[:4])
    return ("dati", len(answer), answer[:HEAD])


def reference(label):
    """The reference answers of a probe, in the same shape as exchange() returns."""
    out = []
    for item in REFERENCE[label]:
        out.append(item if item in ("silenzio", "chiuso", "aperta") else bytes.fromhex(item))
    return out


def name_from(answer):
    """The PC name in a ServerAlive2 answer: first name in UTF-16, or None."""
    found = NAME_RE.search(answer)
    return found[1].decode("utf-16-le") if found else None


# Answers that carry the PC name and addresses: their length depends on those, so it is not compared.
NAME_LENGTH_FREE = {"ServerAlive2"}


def compare(label, got, ref):
    if got == ["non risponde"]:
        return "non risponde"
    with_length = label not in NAME_LENGTH_FREE
    same = len(got) == len(ref) and all(
        shape(a, with_length) == shape(b, with_length) for a, b in zip(got, ref)
    )
    return "uguale" if same else "diverso"


def parse_ports(text):
    """'135=21135,139=21139' -> {135: 21135, 139: 21139}."""
    ports = {}
    for part in filter(None, (text or "").split(",")):
        logical, _, actual = part.partition("=")
        ports[int(logical)] = int(actual)
    return ports


def run(host, ports, name=None):
    def actual(port):
        return ports.get(port, port)

    if name is None:
        answers = exchange(host, actual(135), [bind(OXID, 0, 0), request(5, b"")])
        if len(answers) == 2 and isinstance(answers[1], bytes):
            name = name_from(answers[1])
    results = []
    for label, port, messages in probes(name):
        got = exchange(host, actual(port), messages)
        results.append((label, compare(label, got, reference(label))))
    if name is None:
        for label in ("139 nome giusto", "139 nome 00"):
            results.append((label, "non verificato: nome non trovato (usa --nome)"))
    return results


def silent(host, port, connect=socket.create_connection):
    """A closed port should stay silent: no refusal, no answer."""
    try:
        connect((host, port), CLOSED_TIMEOUT).close()
    except (TimeoutError, socket.timeout):
        return "tace"
    except ConnectionRefusedError:
        return "rifiuta"
    except OSError:
        return "non risponde"
    return "aperta"


def check_closed(host, ports, connect=socket.create_connection):
    known = ports.get(135, 135)
    if exchange(host, known, [])[0] == "non risponde":
        print("Controllo impossibile: la porta 135 non risponde. La scheda e' spenta o la rete non la vede.")
        return 1
    chosen = random.sample([p for p in range(20000, 60000) if p not in USED], 5)
    with ThreadPoolExecutor(5) as pool:
        results = list(pool.map(lambda p: (p, silent(host, p, connect)), chosen))
    ok = True
    for port, word in results:
        text = {
            "tace": "uguale: tace, come Windows",
            "rifiuta": "diverso: rifiuta la connessione, Windows tace",
            "aperta": "diverso: la porta e' aperta",
            "non risponde": "non risponde",
        }[word]
        print(f"  porta {port}: {text}")
        ok = ok and word == "tace"
    return 0 if ok else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description="Compare the honeypot with a real Windows 11.")
    parser.add_argument("host")
    parser.add_argument("--porte", default="", help="logical=actual ports, e.g. 135=21135,139=21139")
    parser.add_argument("--nome", default=None, help="name of the PC, if it cannot be read from port 135")
    parser.add_argument("--chiuse", action="store_true", help="check that 5 closed ports stay silent")
    args = parser.parse_args(argv)
    ports = parse_ports(args.porte)
    if args.chiuse:
        return check_closed(args.host, ports)
    results = run(args.host, ports, args.nome)
    for label, word in results:
        print(f"  {label:<22} {word}")
    return 0 if all(word == "uguale" for _label, word in results) else 1


if __name__ == "__main__":
    sys.exit(main())
