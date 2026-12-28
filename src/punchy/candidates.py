"""Candidates: addresses where a peer may be reachable, as they travel over signaling."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

# check order inside one transport: lower first
_TYPE_ORDER = {
    "host": 0,
    "ll": 1,
    "ipv6": 2,
    "public": 3,
    "overlay": 4,
    "upnp": 5,
    "natpmp": 6,
    "pcp": 7,
    "srflx": 8,
    "pp": 9,
    "teredo": 10,
    "relay": 20,
}

TYPES = tuple(_TYPE_ORDER)


@dataclass(frozen=True)
class Candidate:
    """One address a peer offers.

    ``type`` is one of ``host``, ``ll``, ``ipv6``, ``public``, ``overlay``, ``teredo``,
    ``srflx`` (STUN-mapped), ``upnp``, ``natpmp``, ``pcp`` (router mappings) and ``pp``
    (public IP with the local TCP port, for port-preserving NATs).
    """

    proto: str
    ip: str
    port: int
    type: str

    @property
    def order(self) -> int:
        return _TYPE_ORDER.get(self.type, 15)

    def to_wire(self) -> list[Any]:
        return [self.proto, self.ip, self.port, self.type]

    @classmethod
    def from_wire(cls, v: Any) -> Candidate | None:
        """Parse a wire candidate; None when it is malformed."""
        try:
            proto, ip, port, typ = v
            port = int(port)
        except (TypeError, ValueError):
            return None
        if proto not in ("udp", "tcp") or not isinstance(ip, str) or not 0 < port < 65536:
            return None
        if not isinstance(typ, str) or len(typ) > 16 or len(ip) > 64:
            return None
        return cls(proto, ip, port, typ)

    def __str__(self) -> str:
        host = f"[{self.ip}]" if ":" in self.ip else self.ip
        return f"{self.proto}/{self.type} {host}:{self.port}"
