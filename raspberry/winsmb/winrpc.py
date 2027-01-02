"""Fake DCE/RPC on TCP 135: endpoint mapper and ServerAlive2 (see winrpc_module.py).

Pure logic: bytes in, bytes out. The answers copy a real Windows 11 capture
(see test_winrpc.py), with only names, addresses and counters changed.
Bad input raises ValueError and the module closes the connection.
"""

import itertools
import socket
import struct
import uuid

MAX_FRAG = 5840  # largest PDU accepted, as Windows announces it
MAX_REQUESTS = 64  # per connection
MAX_CONTEXTS = 8  # per bind

EPM = "e1af8308-5d1f-11c9-91a4-08002b14a0fa"  # endpoint mapper v3.0
OXID = "99fcfec4-5260-101b-bbcb-00aa0021347a"  # ServerAlive2 v0.0
NDR = ("8a885d04-1ceb-11c9-9fe8-08002b104860", 2)
NDR64 = ("71710533-beba-4937-8319-b5dbef9ccc36", 1)
BTFN = ("6cb71c2c-9812-4540-0300-000000000000", 1)
KNOWN = {(EPM, 3): "epm", (OXID, 0): "oxid"}

NOT_REGISTERED = 0x16C9A0D6  # ept_map: nothing to return
OP_RANGE = 0x1C010002  # fault: operation number out of range
ACTIONS = ["collegamento", "estraneo", "bind", "nome", "elenco"]

HEADER = struct.Struct("<BBBB4sHHI")
DREP = b"\x10\x00\x00\x00"
_assoc_groups = itertools.count(0x3700)  # increasing, as on Windows

# ept_lookup answer: 4 services, the TCP one points at the host address.
EPT_LOOKUP = bytes.fromhex("00000000a5649f7f32119947b7b4e95c9ccb523d04000000040000000000000004000000000000000000000000000000000000000100000000000000140000004e676320506f70204b6579205365727669636500000000000000000000000000000000000200000000000000140000004e676320506f70204b6579205365727669636500000000000000000000000000000000000300000000000000140000004e676320506f70204b6579205365727669636500000000000000000000000000000000000400000000000000140000004e676320506f70204b65792053657276696365004b0000004b000000050013000dae27a2515b82f241b4a91ac9557a101801000200000013000d045d888aeb1cc9119fe808002b10486002000200000001000b020000000100070200c2000100090400c0a80114004a0000004a000000040013000dae27a2515b82f241b4a91ac9557a101801000200000013000d045d888aeb1cc9119fe808002b10486002000200000001000c020000000100100a0073616d7373206c70630000005700000057000000040013000dae27a2515b82f241b4a91ac9557a101801000200000013000d045d888aeb1cc9119fe808002b10486002000200000001000c0200000001001017005369644b6579204c6f63616c20456e6420506f696e7400005200000052000000040013000dae27a2515b82f241b4a91ac9557a101801000200000013000d045d888aeb1cc9119fe808002b10486002000200000001000c02000000010010120070726f7465637465645f73746f7261676500000000000000")
EPT_HOST = b"\xc0\xa8\x01\x14"  # address of the host inside EPT_LOOKUP
# ServerAlive2: security bindings and trailing units, taken from the capture.
ALIVE2_SECURITY = bytes.fromhex("0900ffff00001e00ffff00001000ffff00000a00ffff00001600ffff00001f00ffff00000e00ffff00000000")


def _pdu(ptype, flags, call_id, body):
    return HEADER.pack(5, 0, ptype, flags, DREP, 16 + len(body), 0, call_id) + body


def _unpack(fmt, data, offset):
    try:
        return struct.unpack_from(fmt, data, offset)
    except struct.error:
        raise ValueError("PDU troppo corto")


def _alive2_stub(name, addresses):
    strings = b""
    for text in [name] + list(addresses):
        strings += struct.pack("<H", 7) + text.encode("utf-16-le") + b"\x00\x00"
    strings += b"\x00\x00"
    security = len(strings) // 2  # where the security part starts, in 2-byte units
    total = security + len(ALIVE2_SECURITY) // 2
    stub = (
        struct.pack("<HH", 5, 7)  # COM version 5.7
        + struct.pack("<I", 0x00020000)  # pointer to the array
        + struct.pack("<I", total)
        + struct.pack("<HH", total, security)
        + strings
        + ALIVE2_SECURITY
    )
    return stub + bytes(-len(stub) % 4) + bytes(8)  # reserved and status


def _ept_entries():
    """Split the captured answer: [(entry, tower)], so that fewer can be sent."""
    head, entry = 36, 48
    towers, pos = [], head + 4 * entry
    for _ in range(4):
        size = struct.unpack_from("<I", EPT_LOOKUP, pos)[0]
        end = pos + 8 + size
        towers.append(EPT_LOOKUP[pos:end])
        pos = end + (-end % 4)
    return [(EPT_LOOKUP[head + i * entry : head + (i + 1) * entry], t) for i, t in enumerate(towers)]


EPT_ENTRIES = _ept_entries()
EPT_HANDLE = EPT_LOOKUP[:20]


def _ept_stub(address, start, most):
    """Entries from start, most at most; then "no more", as an endpoint mapper ends its list."""
    chosen = EPT_ENTRIES[start : start + most]
    if not chosen:
        return bytes(20) + struct.pack("<5I", 0, most, 0, 0, NOT_REGISTERED)
    body = EPT_HANDLE + struct.pack("<4I", len(chosen), most, 0, len(chosen))
    # Pointers count from 1 in every answer.
    for number, (entry, _) in enumerate(chosen, 1):
        body += entry[:16] + struct.pack("<I", number) + entry[20:]
    for _, tower in chosen:
        body += bytes(-len(body) % 4) + tower.replace(EPT_HOST, socket.inet_aton(address))
    return body + bytes(-len(body) % 4) + bytes(4)


class Conversation:
    """One TCP connection: answers one PDU at a time."""

    def __init__(self, computer, address):
        self.computer = computer
        self.address = address
        self.contexts = {}  # accepted context id -> (kind, interface uuid)
        self.requests = 0
        self.listed = 0  # endpoint entries already sent
        self.action = ACTIONS[0]
        self.interface = ""
        self.foreign = False  # not RPC: silence from now on

    def feed(self, buf):
        """Handle the first complete PDU of buf.

        Returns (answer, used): used is 0 when more bytes are needed.
        """
        if buf[0] != 5 or (len(buf) > 1 and buf[1] != 0):
            return self._foreign(buf)
        if len(buf) < 16:
            return b"", 0
        _v, _m, ptype, flags, _drep, frag, _auth, call_id = HEADER.unpack_from(buf)
        if frag < 16 or frag > MAX_FRAG:
            raise ValueError("frammento fuori misura")
        if len(buf) < frag:
            return b"", 0
        body = buf[16:frag]
        self.requests += 1
        if self.requests > MAX_REQUESTS:
            raise ValueError("troppe richieste")
        if ptype in (11, 14):
            return self._bind(ptype, call_id, body), frag
        if ptype == 0:
            return self._request(call_id, flags, body), frag
        return self._foreign(buf)

    def _foreign(self, buf):
        self.foreign = True
        self._note("estraneo")
        return b"", len(buf)

    def _note(self, action):
        if ACTIONS.index(action) > ACTIONS.index(self.action):
            self.action = action

    def _bind(self, ptype, call_id, body):
        _maxx, _maxr, _assoc, count = _unpack("<HHIB", body, 0)[:4]
        if count == 0 or count > MAX_CONTEXTS:
            raise ValueError("contesti fuori misura")
        offset, contexts = 12, []
        for _ in range(count):
            ctx_id, n_syntax = _unpack("<HB", body, offset)
            offset += 4
            iface = _unpack("<16sI", body, offset)
            offset += 20
            if not 0 < n_syntax <= 8:
                raise ValueError("sintassi fuori misura")
            syntaxes = []
            for _ in range(n_syntax):
                raw, ver = _unpack("<16sI", body, offset)
                syntaxes.append((uuid.UUID(bytes_le=raw), ver))
                offset += 20
            contexts.append((ctx_id, iface, syntaxes))
        return self._answer_bind(ptype, call_id, contexts)

    def _answer_bind(self, ptype, call_id, contexts):
        # contexts: (context id, (interface bytes, version), [syntax (str, version)])
        names = []
        for cid, (raw, ver), syntaxes in contexts:
            iface = str(uuid.UUID(bytes_le=raw))
            names.append((cid, iface, KNOWN.get((iface, ver)), [(str(s), v) for s, v in syntaxes]))
        # For each interface the last NDR/NDR64 context wins, as in the capture.
        winner = {}
        for cid, _iface, kind, syn in names:
            if kind and any(s in (NDR, NDR64) for s in syn):
                winner[kind] = cid
        results = []
        for cid, iface, kind, syn in names:
            if kind is None:
                results.append((2, 1, None))
            elif winner.get(kind) == cid:
                results.append((0, 0, NDR if NDR in syn else NDR64))
                self.contexts[cid] = (kind, iface)
            elif any(s in (NDR, NDR64) for s in syn):
                results.append((2, 2, None))
            else:
                results.append((3, 3, None))
        self.interface = names[-1][1]
        self._note("bind")
        return self._ack(ptype, call_id, results)

    def _ack(self, ptype, call_id, results):
        body = struct.pack("<HHI", MAX_FRAG, MAX_FRAG, next(_assoc_groups))
        sec = b"135\x00"
        body += struct.pack("<H", len(sec)) + sec
        body += b"\x00" * (-(16 + len(body)) % 4)
        body += struct.pack("<B3x", len(results))
        for result, reason, syntax in results:
            if syntax is None:
                body += struct.pack("<HH20x", result, reason)
            else:
                body += struct.pack("<HH16sI", result, reason, uuid.UUID(syntax[0]).bytes_le, syntax[1])
        return _pdu(ptype + 1, 0x03, call_id, body)

    def _request(self, call_id, flags, body):
        alloc, ctx_id, opnum = _unpack("<IHH", body, 0)
        start = 8 + (16 if flags & 0x80 else 0)  # skip the object UUID if present
        stub = body[start:]
        if len(body) < start:
            raise ValueError("richiesta troppo corta")
        if ctx_id not in self.contexts:
            raise ValueError("contesto sconosciuto")
        kind, iface = self.contexts[ctx_id]
        self.interface = iface
        if kind == "epm" and opnum == 2:
            self._note("elenco")
            if len(stub) < 40:
                raise ValueError("richiesta troppo corta")
            most = struct.unpack_from("<I", stub, len(stub) - 4)[0]
            if stub[-24:-4] == bytes(20):  # no handle: the list starts again
                self.listed = 0
            stub = _ept_stub(self.address, self.listed, most)
            self.listed += min(most, len(EPT_ENTRIES))
        elif kind == "epm" and opnum == 3:
            self._note("elenco")
            if len(stub) < 4:
                raise ValueError("richiesta troppo corta")
            most = struct.unpack_from("<I", stub, len(stub) - 4)[0]
            stub = bytes(20) + struct.pack("<5I", 0, most, 0, 0, NOT_REGISTERED)
        elif kind == "oxid" and opnum == 5:
            self._note("nome")
            stub = _alive2_stub(self.computer, [self.address])
        else:
            return _pdu(3, 0x23, call_id, struct.pack("<IHBBI4x", 0x20, ctx_id, 0, 0, OP_RANGE))
        return _pdu(2, 0x03, call_id, struct.pack("<IHBx", len(stub), ctx_id, 0) + stub)
