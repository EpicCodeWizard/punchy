"""Self-signed certificates and pinned TLS contexts (for tls, https, wss and QUIC)."""

from __future__ import annotations

import datetime
import hashlib
import os
import ssl
import tempfile
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


class Cert:
    """A per-peer self-signed certificate. ``fingerprint`` (SHA-256 of the DER) goes in the offer."""

    def __init__(self) -> None:
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "punchy")])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=7))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("punchy")]), critical=False)
            .sign(key, hashes.SHA256())
        )
        self.certificate: Any = cert
        self.private_key: Any = key
        self.der = cert.public_bytes(serialization.Encoding.DER)
        self.fingerprint = hashlib.sha256(self.der).hexdigest()
        self._server_ctx: ssl.SSLContext | None = None

    def server_context(self) -> ssl.SSLContext:
        """A server context presenting this certificate."""
        if self._server_ctx is None:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            pem = self.certificate.public_bytes(serialization.Encoding.PEM)
            kpem = self.private_key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            )
            fd, path = tempfile.mkstemp(suffix=".pem")
            try:
                with os.fdopen(fd, "wb") as f:
                    f.write(pem + kpem)
                ctx.load_cert_chain(path)
            finally:
                os.unlink(path)
            self._server_ctx = ctx
        return self._server_ctx


def client_context() -> ssl.SSLContext:
    """A client context that accepts any certificate; check the pin with :func:`pin_ok`."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def pin_ok(transport: Any, fingerprint: str) -> bool:
    """True when the TLS peer's certificate matches ``fingerprint``."""
    obj = transport.get_extra_info("ssl_object") if transport is not None else None
    if obj is None:
        return False
    der = obj.getpeercert(binary_form=True)
    return bool(der) and hashlib.sha256(der).hexdigest() == fingerprint
