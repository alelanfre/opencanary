"""OpenCanary module: our own name on NetBIOS and LLMNR (see winnames.py)."""

import functools
import random
import socket
import time

from opencanary.modules import CanaryService
from twisted.application import service
from twisted.internet import reactor
from twisted.internet.error import CannotListenError
from twisted.internet.protocol import DatagramProtocol
from twisted.python import log

import winnames

LOG_QUERY = 99007
JOIN_AGAIN = 30  # seconds between attempts to join the LLMNR group


class NamesProtocol(DatagramProtocol):
    def __init__(self, owner, answer, group=None):
        self.owner, self.answer, self.group = owner, answer, group
        self.again = None  # the next attempt to join, if the last one failed
        self.told = False

    def startProtocol(self):
        if self.group:
            self.join()

    def stopProtocol(self):
        if self.again is not None:
            self.again.cancel()
            self.again = None

    def join(self):
        self.again = None
        self.transport.joinGroup(self.group).addErrback(self.not_joined)

    def not_joined(self, err):
        # No network yet, as after a power cut: the board starts before the router.
        if not self.told:
            self.told = True
            log.msg("winnames: no LLMNR group yet, trying again: %s" % err.value)
        if self.transport is not None:
            self.again = reactor.callLater(JOIN_AGAIN, self.join)

    def datagramReceived(self, data, addr):
        peer, port = addr[0], addr[1]
        got = self.answer(data, peer, self.owner.computer, winnames.own_address)
        if got is None:
            return
        if self.group:  # LLMNR: wait a random 0-100 ms, as the spec says
            reactor.callLater(random.uniform(0, 0.1), self.transport.write, got.reply, addr)
        else:
            self.transport.write(got.reply, addr)
        if self.owner.throttle.allow((peer, got.protocol, got.kind)):
            self.owner.log(
                {"PROTOCOL": got.protocol, "QUERY": got.query, "TYPE": got.kind},
                logtype=LOG_QUERY,
                src_host=peer,
                src_port=port,
                dst_host=got.us,
                dst_port=self.owner.port_for(got.protocol),
            )


class _UDPListener(service.Service):
    """Listens on one UDP port; if the port is taken, it says so and the others still start."""

    def __init__(self, port, protocol, interface):
        self.port, self.protocol, self.interface = port, protocol, interface
        self.listening = None

    def startService(self):
        service.Service.startService(self)
        # Only the multicast port can join the LLMNR group.
        listen = reactor.listenMulticast if self.protocol.group else reactor.listenUDP
        try:
            self.listening = listen(self.port, self.protocol, interface=self.interface)
        except CannotListenError as err:
            log.msg("winnames: UDP port %d is busy, skipped: %s" % (self.port, err))

    def stopService(self):
        service.Service.stopService(self)
        if self.listening is not None:
            return self.listening.stopListening()


class CanaryWinNames(CanaryService):
    NAME = "winnames"

    def __init__(self, config=None, logger=None):
        CanaryService.__init__(self, config, logger)
        self.enabled = config.moduleEnabled(self.NAME)
        self.nbns_port = int(config.getVal("winnames.nbns_port", default=137))
        self.llmnr_port = int(config.getVal("winnames.llmnr_port", default=5355))
        self.listen_addr = config.getVal("device.listen_addr", default="")
        # Same name everywhere: the board's own, set by travestimento.sh.
        self.computer = socket.gethostname().split(".")[0].upper()[:15]
        self.throttle = winnames.Throttle(time.monotonic)

    def port_for(self, protocol):
        return self.nbns_port if protocol == "NetBIOS" else self.llmnr_port

    def getService(self):
        if not self.enabled:  # OpenCanary always loads external modules
            return []
        nbns = NamesProtocol(
            self, functools.partial(winnames.nbns_answer, card=winnames.card_address())
        )
        llmnr = NamesProtocol(self, winnames.llmnr_answer, group=winnames.GROUP)
        return [
            _UDPListener(self.nbns_port, nbns, self.listen_addr),
            _UDPListener(self.llmnr_port, llmnr, self.listen_addr),
        ]
