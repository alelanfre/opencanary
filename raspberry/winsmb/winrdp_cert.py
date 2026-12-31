"""Self-signed certificate for the fake Remote Desktop, like a Windows 11 PC.

One PEM file holds the key and the certificate. It is kept across restarts,
so the fingerprint a client saw yesterday is still the same today.
"""

import datetime
import os
import re
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

VALID_DAYS = 182
RENEW_BEFORE = datetime.timedelta(days=7)
PEM_BLOCK = re.compile(rb"-----BEGIN [^-]+-----.*?-----END [^-]+-----", re.S)


def _subject(name):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])


def _usable(path, name):
    """True when the file holds our key and certificate, for this name, not
    about to expire. Any unreadable or odd file counts as unusable."""
    try:
        with open(path, "rb") as f:
            blocks = PEM_BLOCK.findall(f.read())
        cert = x509.load_pem_x509_certificate(
            next(b for b in blocks if b"CERTIFICATE" in b[:40])
        )
        key = serialization.load_pem_private_key(
            next(b for b in blocks if b"PRIVATE KEY" in b[:40]), password=None
        )
    except Exception:  # any failure means: make a new one
        return False
    now = datetime.datetime.now(datetime.timezone.utc)
    return (
        cert.subject == _subject(name)
        and cert.issuer == _subject(name)
        and cert.public_key().public_numbers() == key.public_key().public_numbers()
        and cert.not_valid_before_utc <= now  # made with a wrong clock: remake
        and cert.not_valid_after_utc - now > RENEW_BEFORE
    )


def _make(path, name):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    not_before = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1)
    cert = (
        x509.CertificateBuilder()
        .subject_name(_subject(name))
        .issuer_name(_subject(name))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_before + datetime.timedelta(days=VALID_DAYS))
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=True,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(key, hashes.SHA256())
    )
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ) + cert.public_bytes(serialization.Encoding.PEM)

    # Temporary file in the same folder, then an atomic rename: a crash never
    # leaves half a key behind. mkstemp creates it with mode 0600.
    folder = os.path.dirname(os.path.abspath(path))
    os.makedirs(folder, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=folder, prefix=".rdp-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(pem)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise


def ensure_certificate(path, name):
    """Keep the certificate at `path` if it is still good for `name`; otherwise
    make a new one. Returns the path."""
    if not _usable(path, name):
        _make(path, name)
    return path
