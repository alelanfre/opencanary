"""OpenCanary modules: fake NetBIOS session (port 139) and Delivery Optimization (port 7680).

See winnbt.py. The port 7680 service only listens and hangs up.
"""

import socket
import struct

from opencanary.modules import CanaryService
from opencanary.modules.resource_limits import BoundedConnectionFactory
from twisted.application import internet
from twisted.internet.protocol import Factory, Protocol

import winnbt

LOG_NAMES = 99006
LOG_LOGIN = 99001
LOG_DELIVERY = 99009


class WinNBTProtocol(Protocol):
    def connectionMade(self):
        # Noted now: once the connection is lost the transport forgets them.
        us, peer = self.transport.getHost(), self.transport.getPeer()
        self.ends = {
            "src_host": peer.host,
            "src_port": peer.port,
            "dst_host": us.host,
            "dst_port": us.port,
        }
        self.session = winnbt.Session(self.factory.computer, self.login)

    def login(self, who):
        self.record(LOG_LOGIN, dict(who, **self.session.smb.tool()))

    def record(self, logtype, logdata):
        self.factory.log(logdata, logtype=logtype, **self.ends)

    def connectionLost(self, reason):
        self.record(
            LOG_NAMES,
            {"CALLED": self.session.called, "CALLING": self.session.calling},
        )

    def dataReceived(self, data):
        if self.session.closed:
            return
        try:
            answer = self.session.feed(data)
        except (ValueError, struct.error):
            self.transport.abortConnection()  # Windows resets too
            return
        if answer:
            self.transport.write(answer)
        if self.session.closed:
            self.transport.loseConnection()


class WinDOProtocol(Protocol):
    def connectionMade(self):
        us, peer = self.transport.getHost(), self.transport.getPeer()
        self.ends = {
            "src_host": peer.host,
            "src_port": peer.port,
            "dst_host": us.host,
            "dst_port": us.port,
        }

    def connectionLost(self, reason):
        self.factory.log({}, logtype=LOG_DELIVERY, **self.ends)

    def dataReceived(self, data):
        self.transport.loseConnection()  # silent, and gone at the first bytes


class CanaryWinNBT(Factory, CanaryService):
    NAME = "winnbt"
    protocol = WinNBTProtocol

    def __init__(self, config=None, logger=None):
        CanaryService.__init__(self, config, logger)
        self.enabled = config.moduleEnabled(self.NAME)
        self.port = int(config.getVal("winnbt.port", default=139))
        self.listen_addr = config.getVal("device.listen_addr", default="")
        # Same name everywhere: the board's own, set by travestimento.sh.
        self.computer = socket.gethostname().split(".")[0].upper()[:15]

    def getService(self):
        if not self.enabled:  # OpenCanary always loads external modules
            return []
        factory = BoundedConnectionFactory(
            self,
            self.config,
            self.NAME,
            default_timeout=30,
            default_max_duration=120,
        )
        return internet.TCPServer(self.port, factory, interface=self.listen_addr)


class CanaryWinDO(Factory, CanaryService):
    NAME = "windo"
    protocol = WinDOProtocol

    def __init__(self, config=None, logger=None):
        CanaryService.__init__(self, config, logger)
        self.enabled = config.moduleEnabled(self.NAME)
        self.port = int(config.getVal("windo.port", default=7680))
        self.listen_addr = config.getVal("device.listen_addr", default="")

    def getService(self):
        if not self.enabled:  # OpenCanary always loads external modules
            return []
        factory = BoundedConnectionFactory(
            self,
            self.config,
            self.NAME,
            default_timeout=30,
            default_max_duration=120,
        )
        return internet.TCPServer(self.port, factory, interface=self.listen_addr)
