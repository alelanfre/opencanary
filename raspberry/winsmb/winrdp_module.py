"""OpenCanary module: fake Remote Desktop, NLA only (see winrdp.py)."""

import socket
import struct

from opencanary.modules import CanaryService
from opencanary.modules.resource_limits import BoundedConnectionFactory
from twisted.application import internet
from twisted.internet.protocol import Factory, Protocol

import strumenti
import winrdp
from winrdp_cert import ensure_certificate

LOG_CONNECTION = 99002
LOG_LOGIN = 99003


class WinRDPProtocol(Protocol):
    def connectionMade(self):
        self.announced = False
        # Noted now: once the connection is lost the transport forgets them.
        us, peer = self.transport.getHost(), self.transport.getPeer()
        self.ends = {
            "src_host": peer.host,
            "src_port": peer.port,
            "dst_host": us.host,
            "dst_port": us.port,
        }
        self.session = winrdp.Session(
            self.factory.computer,
            self.factory.context,
            self.request,
            self.login,
        )

    def request(self, user):
        self.announced = True
        data = {"USERNAME": user or ""}
        asked = strumenti.rdp_protocols(self.session.protocols)
        if asked:
            data["PROTOCOLS"] = asked
        self.record(LOG_CONNECTION, self.tool(data))

    def login(self, who):
        self.record(LOG_LOGIN, self.tool(dict(who)))

    def tool(self, data):
        # CLIENT is optional: only when a tool is known.
        if self.session.client:
            data["CLIENT"] = self.session.client
        return data

    def connectionLost(self, reason):
        if not self.announced:  # the client left before it asked for anything
            self.record(LOG_CONNECTION, {"USERNAME": ""})

    def record(self, logtype, logdata):
        self.factory.log(logdata, logtype=logtype, **self.ends)

    def dataReceived(self, data):
        try:
            answer = self.session.feed(data)
        except (ValueError, struct.error):
            self.transport.abortConnection()  # Windows resets too
            return
        if answer:
            self.transport.write(answer)
        if self.session.closed:
            self.transport.loseConnection()


class CanaryWinRDP(Factory, CanaryService):
    NAME = "winrdp"
    protocol = WinRDPProtocol

    def __init__(self, config=None, logger=None):
        CanaryService.__init__(self, config, logger)
        self.enabled = config.moduleEnabled(self.NAME)
        self.port = int(config.getVal("winrdp.port", default=3389))
        self.cert_path = config.getVal("winrdp.cert", default="/var/lib/canary/rdp.pem")
        self.listen_addr = config.getVal("device.listen_addr", default="")
        # Same name everywhere: the board's own, set by travestimento.sh.
        self.computer = socket.gethostname().split(".")[0].upper()[:15]
        self.context = None

    def getService(self):
        if not self.enabled:  # OpenCanary always loads external modules
            return []
        ensure_certificate(self.cert_path, self.computer)
        self.context = winrdp.make_context(self.cert_path)
        factory = BoundedConnectionFactory(
            self,
            self.config,
            self.NAME,
            default_timeout=60,
            default_max_duration=120,
        )
        return internet.TCPServer(self.port, factory, interface=self.listen_addr)
