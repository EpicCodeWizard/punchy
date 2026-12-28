"""STUN (RFC 5389) Binding: the codec, NAT mapping classification and server resolution."""

from __future__ import annotations

import asyncio
import os
import socket
import struct
from dataclasses import dataclass, field
from typing import Any

MAGIC = b"\x21\x12\xa4\x42"
_MAGIC_INT = 0x2112A442
BINDING_REQUEST = 0x0001
BINDING_SUCCESS = 0x0101
XOR_MAPPED = 0x0020
XOR_MAPPED_OLD = 0x8020
MAPPED = 0x0001

Addr = tuple[str, int]


def is_stun(data: bytes) -> bool:
    """True for anything that looks like a STUN message (first two bits zero, magic cookie)."""
    return len(data) >= 20 and data[0] < 2 and data[4:8] == MAGIC


def request(txid: bytes | None = None) -> tuple[bytes, bytes]:
    """A Binding request: (transaction id, bytes)."""
    t = txid or os.urandom(12)
    return t, struct.pack("!HH", BINDING_REQUEST, 0) + MAGIC + t


def parse_request(data: bytes) -> bytes | None:
    """The transaction id of a Binding request, else None."""
    if is_stun(data) and data[0:2] == b"\x00\x01":
        return data[8:20]
    return None


def response(txid: bytes, addr: Addr) -> bytes:
    """A Binding success response carrying XOR-MAPPED-ADDRESS ``addr``."""
    ip, port = addr[0], addr[1]
    xport = port ^ (_MAGIC_INT >> 16)
    if ":" in ip:
        raw = socket.inet_pton(socket.AF_INET6, ip.split("%", 1)[0])
        key = MAGIC + txid
        xip = bytes(a ^ b for a, b in zip(raw, key))
        value = struct.pack("!BBH", 0, 2, xport) + xip
    else:
        raw = socket.inet_aton(ip)
        xip = bytes(a ^ b for a, b in zip(raw, MAGIC))
        value = struct.pack("!BBH", 0, 1, xport) + xip
    attr = struct.pack("!HH", XOR_MAPPED, len(value)) + value
    return struct.pack("!HH", BINDING_SUCCESS, len(attr)) + MAGIC + txid + attr


def parse_response(data: bytes) -> tuple[bytes, Addr | None] | None:
    """(transaction id, mapped address) of a Binding success response, else None."""
    if not is_stun(data) or data[0:2] != b"\x01\x01":
        return None
    txid = data[8:20]
    n = struct.unpack("!H", data[2:4])[0]
    end = min(len(data), 20 + n)
    i = 20
    found: Addr | None = None
    plain: Addr | None = None
    while i + 4 <= end:
        t, ln = struct.unpack("!HH", data[i : i + 4])
        v = data[i + 4 : i + 4 + ln]
        if t in (XOR_MAPPED, XOR_MAPPED_OLD) and len(v) >= 8:
            port = struct.unpack("!H", v[2:4])[0] ^ (_MAGIC_INT >> 16)
            if v[1] == 1:
                ip = socket.inet_ntoa(bytes(a ^ b for a, b in zip(v[4:8], MAGIC)))
                found = (ip, port)
            elif v[1] == 2 and len(v) >= 20:
                key = MAGIC + txid
                ip = socket.inet_ntop(socket.AF_INET6, bytes(a ^ b for a, b in zip(v[4:20], key)))
                found = (ip, port)
        elif t == MAPPED and len(v) >= 8 and v[1] == 1:
            plain = (socket.inet_ntoa(v[4:8]), struct.unpack("!H", v[2:4])[0])
        i += 4 + ((ln + 3) & ~3)
    return txid, found or plain


def parse_server(s: str, default_port: int = 3478) -> tuple[str, int]:
    """``host:port`` (or ``[v6]:port`` or plain ``host``) to (host, port)."""
    s = s.strip()
    if s.startswith("stun:"):
        s = s[5:]
    if s.startswith("["):
        host, _, rest = s[1:].partition("]")
        port = int(rest[1:]) if rest.startswith(":") else default_port
        return host, port
    if s.count(":") == 1:
        host, p = s.split(":")
        return host, int(p)
    return s, default_port


async def resolve_servers(servers: list[str] | tuple[str, ...], family: int = socket.AF_INET) -> list[Addr]:
    """Resolve STUN servers concurrently; unresolvable ones are dropped, duplicates removed."""
    loop = asyncio.get_running_loop()

    async def one(s: str) -> Addr | None:
        try:
            host, port = parse_server(s)
            infos = await asyncio.wait_for(loop.getaddrinfo(host, port, family=family, type=socket.SOCK_DGRAM), 3.0)
        except (OSError, ValueError, asyncio.TimeoutError):
            return None
        for info in infos:
            return (str(info[4][0]), int(info[4][1]))
        return None

    out: list[Addr] = []
    for r in await asyncio.gather(*(one(s) for s in servers)):
        if r is not None and r not in out:
            out.append(r)
    return out


@dataclass
class NatInfo:
    """What STUN taught about the local NAT.

    ``type``: ``open`` (no NAT: the mapped address is local), ``cone`` (endpoint-independent
    mapping), ``symmetric`` (the mapping changes per destination), ``unknown`` (only one
    server answered) or ``blocked`` (no STUN answer: UDP is filtered or no server).
    """

    type: str = "unknown"
    mapped: Addr | None = None
    mapped_b: Addr | None = None
    delta: int = 0
    preserves_port: bool = False
    detail: str = ""
    servers: list[Addr] = field(default_factory=list)

    def to_wire(self) -> dict[str, Any]:
        return {
            "type": self.type,
            "mapped": list(self.mapped) if self.mapped else None,
            "mapped_b": list(self.mapped_b) if self.mapped_b else None,
            "delta": self.delta,
            "preserves_port": self.preserves_port,
        }

    @classmethod
    def from_wire(cls, v: Any) -> NatInfo:
        if not isinstance(v, dict):
            return cls()

        def addr(x: Any) -> Addr | None:
            try:
                return (str(x[0]), int(x[1]))
            except (TypeError, ValueError, IndexError):
                return None

        try:
            delta = int(v.get("delta") or 0)
        except (TypeError, ValueError):
            delta = 0
        return cls(
            type=str(v.get("type") or "unknown"),
            mapped=addr(v.get("mapped")),
            mapped_b=addr(v.get("mapped_b")),
            delta=delta,
            preserves_port=bool(v.get("preserves_port")),
        )

    @property
    def symmetric(self) -> bool:
        return self.type == "symmetric"


def classify(local_port: int, local_ips: set[str], results: list[tuple[Addr, Addr]]) -> NatInfo:
    """Classify the NAT from (server, mapped) pairs gathered on one socket."""
    if not results:
        return NatInfo(type="blocked", detail="no STUN server answered (UDP blocked or no server)")
    (_, a) = results[0]
    info = NatInfo(mapped=a, servers=[s for s, _ in results])
    info.preserves_port = a[1] == local_port
    if a[0] in local_ips and a[1] == local_port:
        info.type = "open"
        info.detail = "the mapped address is local: no NAT"
        return info
    other = next(((s, m) for s, m in results[1:] if s[0] != results[0][0][0]), None)
    if other is None:
        info.type = "unknown"
        info.detail = "only one STUN server answered"
        return info
    b = other[1]
    info.mapped_b = b
    if b == a:
        info.type = "cone"
        info.detail = "endpoint-independent mapping"
    else:
        info.type = "symmetric"
        info.delta = b[1] - a[1]
        info.detail = f"mapping changes per destination (port delta {info.delta})"
    return info
