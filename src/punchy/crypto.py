"""Keys: the long-term identity, the per-connection key exchange and the AEAD ciphers.

Each connect makes a fresh X25519 key pair. Both public keys travel over signaling; the
shared secret (plus an optional pre-shared key) gives a master secret, and from it one key
per direction per path id. A path id (``cid``) is 8 random bytes chosen by the sender, so no
two paths ever share a key and a nonce counter can start at zero on each.

An optional Ed25519 identity signs the ephemeral key, so a peer that pins the identity
(``Config.expect_peer``) cannot be fooled by whoever runs the signaling channel.
"""

from __future__ import annotations

import hashlib
import hmac
import os
from pathlib import Path
from typing import Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

PROTOCOL = b"punchy/1"
TAG_LEN = 16


class Aead(Protocol):
    def encrypt(self, nonce: bytes, data: bytes | memoryview, associated_data: bytes | memoryview | None) -> bytes: ...

    def decrypt(self, nonce: bytes, data: bytes | memoryview, associated_data: bytes | memoryview | None) -> bytes: ...


def hkdf(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    """HKDF-SHA256."""
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt or None, info=info).derive(ikm)


def make_aead(cipher: str, key: bytes) -> Aead:
    """An AEAD for ``cipher`` (``chacha20`` or ``aesgcm``) with a 32-byte key."""
    if cipher == "aesgcm":
        return AESGCM(key)
    return ChaCha20Poly1305(key)


def _raw_public(key: X25519PublicKey | Ed25519PublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def parse_key(value: bytes | str) -> bytes:
    """A 32-byte public key from raw bytes or hex text."""
    if isinstance(value, str):
        raw = bytes.fromhex(value.strip())
    else:
        raw = bytes(value)
    if len(raw) != 32:
        raise ValueError("a public key is 32 bytes (64 hex digits)")
    return raw


class Identity:
    """A long-term Ed25519 identity. Its public key is what peers pin."""

    def __init__(self, key: Ed25519PrivateKey | None = None) -> None:
        self._key = key or Ed25519PrivateKey.generate()

    @classmethod
    def generate(cls) -> Identity:
        """A new random identity."""
        return cls()

    @classmethod
    def from_private_bytes(cls, data: bytes) -> Identity:
        """The identity whose 32-byte private key is ``data``."""
        return cls(Ed25519PrivateKey.from_private_bytes(data))

    @classmethod
    def load(cls, path: str | os.PathLike[str]) -> Identity:
        """Read an identity saved with :meth:`save` (hex private key)."""
        return cls.from_private_bytes(bytes.fromhex(Path(path).read_text().strip()))

    @classmethod
    def load_or_create(cls, path: str | os.PathLike[str]) -> Identity:
        """Load the identity at ``path``, creating and saving a new one if it is missing."""
        p = Path(path)
        if p.exists():
            return cls.load(p)
        ident = cls.generate()
        ident.save(p)
        return ident

    def save(self, path: str | os.PathLike[str]) -> None:
        """Write the private key as hex. Keep the file private."""
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(self.private_bytes().hex() + "\n")
        try:
            os.chmod(p, 0o600)
        except OSError:
            pass

    def private_bytes(self) -> bytes:
        """The raw 32-byte private key."""
        return self._key.private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
        )

    @property
    def public_key(self) -> bytes:
        """The raw 32-byte public key."""
        return _raw_public(self._key.public_key())

    @property
    def public_hex(self) -> str:
        """The public key as 64 hex digits."""
        return self.public_key.hex()

    def sign(self, data: bytes) -> bytes:
        return self._key.sign(data)

    def __repr__(self) -> str:
        return f"Identity({self.public_hex[:16]}...)"


def verify(public_key: bytes, signature: bytes, data: bytes) -> bool:
    """True when ``signature`` is ``public_key``'s Ed25519 signature of ``data``."""
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, data)
    except (InvalidSignature, ValueError):
        return False
    return True


def offer_signature_data(ephemeral_public: bytes) -> bytes:
    """What an identity signs: the protocol label and the connect's ephemeral key."""
    return PROTOCOL + b" offer " + ephemeral_public


class Ephemeral:
    """The per-connect X25519 key pair."""

    def __init__(self) -> None:
        self._key = X25519PrivateKey.generate()
        self.public = _raw_public(self._key.public_key())

    def exchange(self, peer_public: bytes) -> bytes:
        return self._key.exchange(X25519PublicKey.from_public_bytes(peer_public))


class KeySchedule:
    """Every key of one connection, derived from the X25519 exchange."""

    def __init__(
        self,
        ephemeral: Ephemeral,
        peer_public: bytes,
        psk: bytes | str | None = None,
        cipher: str = "chacha20",
    ) -> None:
        if len(peer_public) != 32:
            raise ValueError("peer key must be 32 bytes")
        if peer_public == ephemeral.public:
            raise ValueError("peer used our own key (reflected offer)")
        shared = ephemeral.exchange(peer_public)
        lo, hi = sorted((ephemeral.public, peer_public))
        salt = hashlib.sha256(PROTOCOL + lo + hi).digest()
        ikm = shared
        if psk:
            p = psk.encode() if isinstance(psk, str) else bytes(psk)
            ikm += hashlib.sha256(PROTOCOL + b" psk " + p).digest()
        self.cipher = cipher
        self.my_public = ephemeral.public
        self.peer_public = peer_public
        self.master = hkdf(ikm, salt, PROTOCOL + b" master")
        self._send_base = hkdf(self.master, b"", PROTOCOL + b" dir " + ephemeral.public)
        self._recv_base = hkdf(self.master, b"", PROTOCOL + b" dir " + peer_public)
        self.controlling = ephemeral.public > peer_public
        """Exactly one side is controlling; it owns the even stream ids."""
        self.relay_token = hashlib.sha256(PROTOCOL + b" relay " + lo + hi).hexdigest()
        """What both sides tell a punchy relay server so it pairs them (reveals no key)."""
        digest = hmac.new(self.master, PROTOCOL + b" sas", hashlib.sha256).digest()
        self.sas = f"{int.from_bytes(digest[:4], 'big') % 1_000_000:06d}"
        """Six digits both sides show; equal digits mean no one is in the middle."""

    def send_aead(self, cid: bytes) -> Aead:
        """The cipher this side sends with on path ``cid``."""
        return make_aead(self.cipher, hkdf(self._send_base, b"", b"path " + cid))

    def recv_aead(self, cid: bytes) -> Aead:
        """The cipher the peer sends with on path ``cid``."""
        return make_aead(self.cipher, hkdf(self._recv_base, b"", b"path " + cid))


def new_cid() -> bytes:
    """A random 8-byte path id."""
    return os.urandom(8)


def nonce(counter: int) -> bytes:
    """The 12-byte AEAD nonce for a packet or record counter."""
    return counter.to_bytes(12, "big")
