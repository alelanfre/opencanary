"""OpenCanary module: fake Windows file sharing (see winsmb.py)."""

import socket
import struct

from opencanary.modules import CanaryService
from opencanary.modules.resource_limits import BoundedConnectionFactory
from twisted.application import internet
from twisted.internet.protocol import Factory, Protocol

import strumenti
import winsmb

LOG_CONNECTION = 99000
LOG_LOGIN = 99001
LOG_OTHER = 99008


class WinSMBProtocol(Protocol):
    def connectionMade(self):
        self.buffer = b""
        self.logged = False
        # Noted now: once the connection is lost the transport forgets them.
        us, peer = self.transport.getHost(), self.transport.getPeer()
        self.ends = {
            "src_host": peer.host,
            "src_port": peer.port,
            "dst_host": us.host,
            "dst_port": us.port,
        }
        self.session = winsmb.Session(self.factory.computer, self.login)
        self.record(LOG_CONNECTION, {})

    def login(self, who):
        self.logged = True
        self.record(LOG_LOGIN, dict(who, **self.session.tool()))

    def connectionLost(self, reason):
        # Not logged in, but the client said something worth noting.
        if not self.logged and self.session.hint:
            self.record(LOG_OTHER, {
                "ACTION": self.session.hint,
                "CLIENT": self.session.client or "",
                "DIALECT": strumenti.dialect_name(self.session.dialect or 0),
            })

    def record(self, logtype, logdata):
        self.factory.log(logdata, logtype=logtype, **self.ends)

    def dataReceived(self, data):
        self.buffer += data
        while len(self.buffer) >= 4:
            size = struct.unpack(">I", self.buffer[:4])[0]
            if size > winsmb.MAX_MESSAGE:
                self.session.refused()
                self.transport.abortConnection()
                return
            if len(self.buffer) < 4 + size:
                return
            message, self.buffer = self.buffer[4 : 4 + size], self.buffer[4 + size :]
            try:
                answer = self.session.reply(message)
            except (ValueError, struct.error):
                self.transport.abortConnection()  # Windows resets too
                return
            if answer:
                self.transport.write(struct.pack(">I", len(answer)) + answer)


class CanaryWinSMB(Factory, CanaryService):
    NAME = "winsmb"
    protocol = WinSMBProtocol

    def __init__(self, config=None, logger=None):
        CanaryService.__init__(self, config, logger)
        self.enabled = config.moduleEnabled(self.NAME)
        self.port = int(config.getVal("winsmb.port", default=445))
        self.listen_addr = config.getVal("device.listen_addr", default="")
        # Same name everywhere: the board's own, set by travestimento.sh.
        self.computer = socket.gethostname().split(".")[0].upper()[:15]

    def getService(self):
        if not self.enabled:  # OpenCanary always loads external modules
            return []
        factory = BoundedConnectionFactory(
            self, self.config, self.NAME, default_timeout=30
        )
        return internet.TCPServer(self.port, factory, interface=self.listen_addr)
