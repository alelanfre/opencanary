"""OpenCanary module: fake Windows RPC endpoint mapper on TCP 135 (see winrpc.py)."""

import socket

from opencanary.modules import CanaryService
from opencanary.modules.resource_limits import BoundedConnectionFactory
from twisted.application import internet
from twisted.internet.protocol import Factory, Protocol

import winrpc

LOG_ENDPOINT = 99005


class WinRPCProtocol(Protocol):
    def connectionMade(self):
        self.buffer = b""
        # Noted now: once the connection is lost the transport forgets them.
        us, peer = self.transport.getHost(), self.transport.getPeer()
        self.ends = {
            "src_host": peer.host,
            "src_port": peer.port,
            "dst_host": us.host,
            "dst_port": us.port,
        }
        self.session = winrpc.Conversation(self.factory.computer, us.host)

    def connectionLost(self, reason):
        # One line per connection, with the most significant thing it did.
        self.factory.log(
            {"ACTION": self.session.action, "INTERFACE": self.session.interface},
            logtype=LOG_ENDPOINT,
            **self.ends
        )

    def dataReceived(self, data):
        if self.session.foreign:  # not RPC: silence, the idle timeout closes it
            return
        self.buffer += data
        try:
            while self.buffer:
                answer, used = self.session.feed(self.buffer)
                if not used:
                    break
                self.buffer = self.buffer[used:]
                if answer:
                    self.transport.write(answer)
                if self.session.foreign:
                    self.buffer = b""
                    break
            if len(self.buffer) > winrpc.MAX_FRAG:
                raise ValueError("buffer too big")
        except ValueError:
            self.transport.abortConnection()  # Windows resets too


class CanaryWinRPC(Factory, CanaryService):
    NAME = "winrpc"
    protocol = WinRPCProtocol

    def __init__(self, config=None, logger=None):
        CanaryService.__init__(self, config, logger)
        self.enabled = config.moduleEnabled(self.NAME)
        self.port = int(config.getVal("winrpc.port", default=135))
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
