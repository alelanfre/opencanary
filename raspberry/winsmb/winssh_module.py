"""OpenCanary module: fake Windows OpenSSH (see winssh.py)."""

import os
import struct
from importlib.resources import files

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from opencanary.modules import CanaryService
from opencanary.modules.resource_limits import BoundedConnectionFactory
from twisted.application import internet
from twisted.conch import error
from twisted.conch import interfaces as conchinterfaces
from twisted.conch.openssh_compat import primes
from twisted.conch.ssh import connection, factory, keys, transport, userauth
from twisted.conch.ssh.common import MP, NS, getNS
from twisted.cred import checkers, credentials, portal
from twisted.cred.error import UnauthorizedLogin
from twisted.internet import defer
from zope.interface import implementer

import winssh

LOG_CONNECTION = 4000
LOG_VERSION = 4001
LOG_LOGIN = 4002
LOG_KEY = 99004
MSG_KEX_DH_GEX_GROUP = 31
GEX_MIN_BITS = 2048


def _text(raw):
    return winssh.clip(raw.decode("utf-8", "replace"))


def _key(path, name, make, pem_format):
    """Load the key file in path, or make it once with mode 0600."""
    full = os.path.join(path, name)
    if not os.path.exists(full):
        data = make().private_bytes(
            serialization.Encoding.PEM, pem_format, serialization.NoEncryption()
        )
        tmp = full + ".tmp"
        if os.path.exists(tmp):
            os.remove(tmp)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as out:
            out.write(data)
        os.replace(tmp, full)
    with open(full, "rb") as data_file:
        return keys.Key.fromString(data_file.read())


def host_keys(path):
    """RSA 3072, ECDSA nistp256 and ed25519 host keys, reused across boots."""
    traditional = serialization.PrivateFormat.TraditionalOpenSSL
    rsa_key = _key(
        path,
        "id_rsa",
        lambda: rsa.generate_private_key(public_exponent=65537, key_size=3072),
        traditional,
    )
    ecdsa_key = _key(
        path,
        "id_ecdsa_nistp256",
        lambda: ec.generate_private_key(ec.SECP256R1()),
        traditional,
    )
    ed_key = _key(
        path,
        "id_ed25519",
        ed25519.Ed25519PrivateKey.generate,
        serialization.PrivateFormat.OpenSSH,
    )
    return {
        b"ssh-rsa": rsa_key,
        b"ecdsa-sha2-nistp256": ecdsa_key,
        b"ssh-ed25519": ed_key,
    }


@implementer(checkers.ICredentialsChecker)
class RefusingChecker:
    """Every login is refused, with a delay added in WinSSHUserAuth."""

    credentialInterfaces = (credentials.IUsernamePassword, credentials.ISSHPrivateKey)

    def requestAvatarId(self, creds):
        return defer.fail(UnauthorizedLogin())


@implementer(portal.IRealm)
class NoRealm:
    def requestAvatar(self, avatarId, mind, *interfaces):
        raise NotImplementedError("no account works here")


class WinSSHUserAuth(userauth.SSHUserAuthServer):
    loginTimeout = winssh.LOGIN_GRACE

    def serviceStarted(self):
        userauth.SSHUserAuthServer.serviceStarted(self)
        self.supportedAuthentications = list(winssh.AUTH)
        self.tries = 0
        self.keysSeen = set()
        self.waitingAnswer = None
        self.canaryLog(
            LOG_VERSION,
            {
                "LOCALVERSION": _text(self.transport.ourVersionString),
                "REMOTEVERSION": _text(self.transport.otherVersionString),
            },
            self.transport.otherVersionString,
        )

    def canaryLog(self, logtype, data, remote):
        client = winssh.client_name(_text(remote))
        if client:
            data["CLIENT"] = client
        self.transport.factory.canaryservice.log(
            data, transport=self.transport.transport, logtype=logtype
        )

    def logLogin(self, user, password):
        self.canaryLog(
            LOG_LOGIN,
            {
                "USERNAME": _text(user),
                "PASSWORD": _text(password),
                "LOCALVERSION": _text(self.transport.ourVersionString),
                "REMOTEVERSION": _text(self.transport.otherVersionString),
            },
            self.transport.otherVersionString,
        )

    def ssh_USERAUTH_REQUEST(self, packet):
        try:
            method = getNS(packet, 3)[2]
        except (ValueError, struct.error, IndexError):
            method = None  # Twisted refuses the malformed request itself
        if method not in (None, b"none"):
            self.tries += 1
            if self.tries > winssh.MAX_TRIES:
                return None  # sent without waiting: the last refusal hangs up
        return userauth.SSHUserAuthServer.ssh_USERAUTH_REQUEST(self, packet)

    def auth_password(self, packet):
        password = getNS(packet[1:])[0]
        self.logLogin(self.user, password)
        return self.checkPassword(self.user, password)

    def checkPassword(self, user, password):
        c = credentials.UsernamePassword(user, password)
        return self.portal.login(c, None, conchinterfaces.IConchUser)

    def auth_publickey(self, packet):
        try:
            _, blob, _ = getNS(packet[1:], 2)
            kind = winssh.key_type(blob)
            fp = winssh.fingerprint(blob)
        except (ValueError, struct.error, IndexError):
            pass
        else:
            if fp not in self.keysSeen and len(self.keysSeen) < 10:
                self.keysSeen.add(fp)
                self.canaryLog(
                    LOG_KEY,
                    {
                        "USERNAME": _text(self.user),
                        "KEYTYPE": kind,
                        "FINGERPRINT": fp,
                        "REMOTEVERSION": _text(self.transport.otherVersionString),
                    },
                    self.transport.otherVersionString,
                )
        return userauth.SSHUserAuthServer.auth_publickey(self, packet)

    def auth_keyboard_interactive(self, packet):
        self.waitingAnswer = defer.Deferred()
        self.waitingAnswer.addCallback(self._checkAnswer)
        self.transport.sendPacket(
            winssh.MSG_USERAUTH_INFO_REQUEST, winssh.info_request()
        )
        return self.waitingAnswer

    def _checkAnswer(self, password):
        return self.checkPassword(self.user, password)

    def ssh_USERAUTH_INFO_RESPONSE(self, packet):
        waiting, self.waitingAnswer = self.waitingAnswer, None
        if waiting is None:
            return
        try:
            password = winssh.info_answer(packet)
        except (ValueError, struct.error):
            waiting.errback(UnauthorizedLogin("bad answer"))
            return
        self.logLogin(self.user, password)
        waiting.callback(password)

    def _ebPassword(self, reason):
        return reason  # the delay is in _ebBadAuth, for every method

    def _ebBadAuth(self, reason):
        if reason.check(error.IgnoreAuthentication):
            return None
        wait = defer.Deferred()
        self.clock.callLater(winssh.rejection_delay(), wait.callback, None)
        wait.addCallback(lambda _: self.sendFailure())
        return wait

    def sendFailure(self):
        if self.tries >= winssh.MAX_TRIES:  # like sshd: no seventh login
            self.transport.sendDisconnect(
                transport.DISCONNECT_NO_MORE_AUTH_METHODS_AVAILABLE,
                b"Too many authentication failures",
            )
            return
        self.transport.sendPacket(
            winssh.MSG_USERAUTH_FAILURE,
            NS(b",".join(self.supportedAuthentications)) + b"\x00",
        )

    def timeoutAuthentication(self):
        self._cancelLoginTimeout = None
        self.transport.transport.loseConnection()  # closes quietly, like sshd


class WinSSHTransport(transport.SSHServerTransport):
    identOk = False
    identBad = False
    head = b""

    def connectionMade(self):
        self.ourVersionString = self.factory.version
        self.factory.canaryservice.log(
            {"SESSION": str(self.transport.sessionno)},
            transport=self.transport,
            logtype=LOG_CONNECTION,
        )
        transport.SSHServerTransport.connectionMade(self)

    def dataReceived(self, data):
        if self.identBad:
            return
        if self.identOk:
            return self._feed(data)
        # Only the first 256 bytes of a chunk are kept until the line is checked.
        self.head += data[: winssh.MAX_IDENT + 1]
        status = winssh.ident_status(self.head)
        if status == winssh.WAIT:
            return None
        if status == winssh.BAD:
            self.identBad = True
            self.head = b""
            self.transport.write(b"Invalid SSH identification string.\r\n")
            self.transport.loseConnection()
            return None
        self.identOk = True
        stream, self.head = self.head + data[winssh.MAX_IDENT + 1 :], b""
        return self._feed(stream)

    def sendKexInit(self):
        # Like sshd: nothing more goes out until the client has said who it is.
        if self.identOk:
            transport.SSHServerTransport.sendKexInit(self)

    def _feed(self, data):
        try:
            return transport.SSHServerTransport.dataReceived(self, data)
        except (ValueError, struct.error, IndexError, KeyError):
            self.transport.loseConnection()
            return None

    def ssh_KEX_DH_GEX_REQUEST(self, packet):
        # The client picks 8192 bits and the server would spend minutes on it.
        if self.ignoreNextPacket:
            self.ignoreNextPacket = 0
            return
        self.dhGexRequest = packet
        minimum = struct.unpack(">3L", packet)[0]
        self.g, self.p = self.factory.getDHPrime(max(minimum, GEX_MIN_BITS))
        self._startEphemeralDH()
        self.sendPacket(MSG_KEX_DH_GEX_GROUP, MP(self.p) + MP(self.g))


class WinSSHFactory(factory.SSHFactory):
    protocol = WinSSHTransport
    services = {
        b"ssh-userauth": WinSSHUserAuth,
        b"ssh-connection": connection.SSHConnection,
    }

    def __init__(self, canary, version, hostkeys):
        self.canaryservice = canary
        self.version = version
        self.privateKeys = hostkeys
        self.publicKeys = {name: key.public() for name, key in hostkeys.items()}
        self.portal = portal.Portal(NoRealm())
        self.portal.registerChecker(RefusingChecker())

    def getPrimes(self):
        for candidate in ("/etc/ssh/moduli", "/private/etc/moduli"):
            try:
                return primes.parseModuliFile(candidate)
            except IOError:
                pass
        return primes.parseModuliFile(
            str(files("opencanary").joinpath("data", "moduli"))
        )

    def buildProtocol(self, addr):
        built = factory.SSHFactory.buildProtocol(self, addr)
        if built is None:
            return None
        built.supportedKeyExchanges = list(winssh.KEX)
        built.supportedPublicKeys = list(winssh.HOST_KEYS)
        built.supportedCiphers = list(winssh.CIPHERS)
        built.supportedMACs = list(winssh.MACS)
        built.supportedCompressions = list(winssh.COMPRESSION)
        return built


class PerAddressFactory(BoundedConnectionFactory):
    """Bounded connections, plus a cap of PER_ADDRESS from one address."""

    def __init__(self, wrappedFactory, config, prefix, **kwargs):
        BoundedConnectionFactory.__init__(
            self, wrappedFactory, config, prefix, **kwargs
        )
        self.addresses = winssh.AddressLimit()

    def buildProtocol(self, addr):
        host = getattr(addr, "host", None)
        if not self.addresses.take(host):
            return None
        protocol = BoundedConnectionFactory.buildProtocol(self, addr)
        if protocol is None:
            self.addresses.give(host)
            return None
        protocol.address = host
        return protocol

    def unregisterProtocol(self, protocol):
        BoundedConnectionFactory.unregisterProtocol(self, protocol)
        self.addresses.give(getattr(protocol, "address", None))


class CanaryWinSSH(CanaryService):
    NAME = "winssh"

    def __init__(self, config=None, logger=None):
        CanaryService.__init__(self, config, logger)
        self.enabled = config.moduleEnabled(self.NAME)
        self.port = int(config.getVal("winssh.port", default=22))
        self.version = config.getVal("winssh.version", default=winssh.VERSION).encode(
            "utf8"
        )
        self.key_path = config.getVal("winssh.key_path", default="/var/lib/canary")
        self.listen_addr = config.getVal("device.listen_addr", default="")

    def getService(self):
        if not self.enabled:  # OpenCanary always loads external modules
            return []
        ssh = WinSSHFactory(self, self.version, host_keys(self.key_path))
        factory_ = PerAddressFactory(
            ssh,
            self.config,
            self.NAME,
            default_timeout=winssh.IDLE_TIMEOUT,
            default_max_duration=winssh.MAX_DURATION,
        )
        return internet.TCPServer(self.port, factory_, interface=self.listen_addr)
