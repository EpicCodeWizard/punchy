"""A TURN client (RFC 8656): allocation, permissions, channel binding and refresh, with the
server reached over UDP or TCP. Opt-in (``Config.relays``); data through it stays end-to-end
encrypted by punchy.

:class:`TurnEndpoint` looks like a :class:`punchy.udp.UdpEndpoint` to the rest of punchy:
``send(data, peer_addr)`` relays a datagram to the peer, and received datagrams reach
``handler(endpoint, data, peer_addr)``. So connectivity checks, the ARQ and datagrams all run
over a TURN allocation without special cases. The relayed address is offered to the peer as a
``relay`` candidate.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import os
import socket
import struct
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

MAGIC = 0x2112A442
MAGIC_B = struct.pack("!I", MAGIC)

ALLOCATE = 0x0003
REFRESH = 0x0004
SEND = 0x0006
DATA = 0x0007
CREATE_PERMISSION = 0x0008
CHANNEL_BIND = 0x0009
SUCCESS = 0x0100
ERROR = 0x0110
INDICATION = 0x0010

A_MAPPED = 0x0001
A_USERNAME = 0x0006
A_INTEGRITY = 0x0008
A_ERROR = 0x0009
A_CHANNEL = 0x000C
A_LIFETIME = 0x000D
A_PEER = 0x0012
A_DATA = 0x0013
A_REALM = 0x0014
A_NONCE = 0x0015
A_RELAYED = 0x0016
A_TRANSPORT = 0x0019
A_XOR_MAPPED = 0x0020
A_SOFTWARE = 0x8022


@dataclass
class TurnSpec:
    host: str
    port: int
    transport: str
    username: str
    password: str


def parse_turn_url(url: str) -> TurnSpec:
    """``turn://user:pass@host:port?transport=udp|tcp`` (``turn:host`` style also accepted)."""
    u = url if "://" in url else url.replace(":", "://", 1)
    p = urlparse(u)
    if p.scheme not in ("turn", "turns") or not p.hostname:
        raise ValueError("expected turn://user:pass@host:port?transport=udp|tcp")
    q = parse_qs(p.query)
    transport = (q.get("transport") or ["udp"])[0].lower()
    if transport not in ("udp", "tcp"):
        raise ValueError("transport must be udp or tcp")
    return TurnSpec(p.hostname, p.port or 3478, transport, unquote(p.username or ""), unquote(p.password or ""))


def _xor_addr(ip: str, port: int, txid: bytes) -> bytes:
    xport = port ^ (MAGIC >> 16)
    if ":" in ip:
        raw = socket.inet_pton(socket.AF_INET6, ip.split("%")[0])
        x = bytes(a ^ b for a, b in zip(raw, MAGIC_B + txid))
        return struct.pack("!BBH", 0, 2, xport) + x
    raw = socket.inet_aton(ip)
    return struct.pack("!BBH", 0, 1, xport) + bytes(a ^ b for a, b in zip(raw, MAGIC_B))


def _peer(ip: str, port: int) -> Callable[[bytes], bytes]:
    return lambda txid: _xor_addr(ip, port, txid)


def _parse_xor(v: bytes, txid: bytes) -> tuple[str, int] | None:
    if len(v) < 8:
        return None
    port = struct.unpack("!H", v[2:4])[0] ^ (MAGIC >> 16)
    if v[1] == 1:
        return socket.inet_ntoa(bytes(a ^ b for a, b in zip(v[4:8], MAGIC_B))), port
    if v[1] == 2 and len(v) >= 20:
        return socket.inet_ntop(socket.AF_INET6, bytes(a ^ b for a, b in zip(v[4:20], MAGIC_B + txid))), port
    return None


def _attr(t: int, v: bytes) -> bytes:
    return struct.pack("!HH", t, len(v)) + v + b"\x00" * (-len(v) % 4)


def build(method: int, cls: int, txid: bytes, attrs: list[tuple[int, bytes]], key: bytes | None = None) -> bytes:
    """A STUN/TURN message; with ``key`` a MESSAGE-INTEGRITY attribute is appended."""
    body = b"".join(_attr(t, v) for t, v in attrs)
    mtype = method | cls
    if key is None:
        return struct.pack("!HH", mtype, len(body)) + MAGIC_B + txid + body
    head = struct.pack("!HH", mtype, len(body) + 24) + MAGIC_B + txid
    mac = hmac.new(key, head + body, hashlib.sha1).digest()
    return head + body + _attr(A_INTEGRITY, mac)


def parse(data: bytes) -> tuple[int, bytes, dict[int, bytes]] | None:
    """(message type, transaction id, attributes) of a STUN/TURN message."""
    if len(data) < 20 or data[0] >= 0x40 or data[4:8] != MAGIC_B:
        return None
    mtype, ln = struct.unpack("!HH", data[:4])
    txid = data[8:20]
    attrs: dict[int, bytes] = {}
    i = 20
    end = min(len(data), 20 + ln)
    while i + 4 <= end:
        t, alen = struct.unpack("!HH", data[i : i + 4])
        attrs.setdefault(t, data[i + 4 : i + 4 + alen])
        i += 4 + alen + (-alen % 4)
    return mtype, txid, attrs


def long_term_key(username: str, realm: str, password: str) -> bytes:
    return hashlib.md5(f"{username}:{realm}:{password}".encode()).digest()


class TurnError(OSError):
    pass


class TurnEndpoint:
    """One TURN allocation, presented as a UDP endpoint."""

    def __init__(self, spec: TurnSpec) -> None:
        self.spec = spec
        self.family = socket.AF_INET
        self.handler: Callable[[Any, bytes, Any], None] | None = None
        self.quic_handler: Any = None
        self.label = "turn-tcp" if spec.transport == "tcp" else "turn-udp"
        self.relayed: tuple[str, int] = ("", 0)
        self.mapped: tuple[str, int] | None = None
        self.local_port = 0
        self.closed = False
        self.transport: Any = None
        self._server: tuple[str, int] = ("", 0)
        self._pending: dict[bytes, asyncio.Future[tuple[int, dict[int, bytes]]]] = {}
        self._realm = ""
        self._nonce = b""
        self._key: bytes | None = None
        self._permitted: dict[str, float] = {}
        self._channels: dict[tuple[str, int], int] = {}
        self._by_channel: dict[int, tuple[str, int]] = {}
        self._next_channel = 0x4000
        self._buf = bytearray()
        self._tasks: list[asyncio.Task[Any]] = []
        self.lifetime = 600

    # connection to the server ----------------------------------------------------------------

    @classmethod
    async def allocate(cls, spec: TurnSpec) -> TurnEndpoint:
        """Connect to the server and allocate a relayed UDP address."""
        ep = cls(spec)
        await ep._open()
        await ep._allocate()
        ep._tasks.append(asyncio.get_running_loop().create_task(ep._refresher()))
        return ep

    async def _open(self) -> None:
        loop = asyncio.get_running_loop()
        infos = await loop.getaddrinfo(
            self.spec.host,
            self.spec.port,
            type=socket.SOCK_STREAM if self.spec.transport == "tcp" else socket.SOCK_DGRAM,
        )
        if not infos:
            raise TurnError(f"cannot resolve {self.spec.host}")
        fam, _, _, _, addr = infos[0]
        self._server = (str(addr[0]), int(addr[1]))
        me = self

        if self.spec.transport == "tcp":

            class TP(asyncio.Protocol):
                def data_received(self, data: bytes) -> None:
                    me._stream(data)

                def connection_lost(self, exc: Exception | None) -> None:
                    me.closed = True

            self.transport, _ = await asyncio.wait_for(
                loop.create_connection(TP, self._server[0], self._server[1]), 5.0
            )
        else:

            class UP(asyncio.DatagramProtocol):
                def datagram_received(self, data: bytes, addr: Any) -> None:
                    me._packet(data)

                def error_received(self, exc: Exception) -> None:
                    pass

            self.transport, _ = await loop.create_datagram_endpoint(UP, remote_addr=self._server, family=fam)
        sock = self.transport.get_extra_info("sockname")
        self.local_port = int(sock[1]) if sock else 0

    def _raw_send(self, data: bytes) -> None:
        if self.closed or self.transport is None:
            return
        try:
            if self.spec.transport == "tcp":
                self.transport.write(data + b"\x00" * (-len(data) % 4) if data[0] >= 0x40 else data)
            else:
                self.transport.sendto(data)
        except (OSError, RuntimeError):
            pass

    def _stream(self, data: bytes) -> None:
        buf = self._buf
        buf += data
        while len(buf) >= 4:
            if buf[0] >= 0x40:
                ln = struct.unpack_from("!H", buf, 2)[0]
                total = 4 + ln + (-ln % 4)
            else:
                total = 20 + struct.unpack_from("!H", buf, 2)[0]
            if len(buf) < total:
                return
            msg = bytes(buf[:total])
            del buf[:total]
            self._packet(msg)

    def _packet(self, data: bytes) -> None:
        if not data:
            return
        if 0x40 <= data[0] < 0x80:
            ch, ln = struct.unpack_from("!HH", data, 0)
            peer = self._by_channel.get(ch)
            if peer is not None and self.handler is not None:
                self.handler(self, data[4 : 4 + ln], peer)
            return
        p = parse(data)
        if p is None:
            return
        mtype, txid, attrs = p
        if mtype == (DATA | INDICATION):
            peer = _parse_xor(attrs.get(A_PEER, b""), txid)
            payload = attrs.get(A_DATA)
            if peer is not None and payload is not None and self.handler is not None:
                self.handler(self, payload, peer)
            return
        fut = self._pending.pop(txid, None)
        if fut is not None and not fut.done():
            fut.set_result((mtype, attrs))

    async def _request(self, method: int, attrs: list[tuple[int, Any]], auth: bool = True) -> dict[int, bytes]:
        """Send a request (retrying on 401/438 with fresh credentials); the success attributes."""
        for _ in range(3):
            txid = os.urandom(12)
            fut: asyncio.Future[tuple[int, dict[int, bytes]]] = asyncio.get_running_loop().create_future()
            self._pending[txid] = fut
            extra: list[tuple[int, bytes]] = []
            key = None
            if auth and self._key is not None:
                extra = [
                    (A_USERNAME, self.spec.username.encode()),
                    (A_REALM, self._realm.encode()),
                    (A_NONCE, self._nonce),
                ]
                key = self._key
            resolved = [(t, v(txid) if callable(v) else v) for t, v in attrs]
            msg = build(method, 0, txid, resolved + extra, key)
            res = None
            for wait in (0.5, 1.0, 2.0):
                self._raw_send(msg)
                try:
                    res = await asyncio.wait_for(asyncio.shield(fut), wait)
                    break
                except asyncio.TimeoutError:
                    continue
            self._pending.pop(txid, None)
            if res is None:
                raise TurnError("no answer from the TURN server")
            mtype, ra = res
            if mtype == (method | SUCCESS):
                ra[-1] = txid
                return ra
            err = ra.get(A_ERROR, b"\x00\x00\x00\x00")
            code = (err[2] & 7) * 100 + err[3] if len(err) >= 4 else 0
            if code in (401, 438) and A_NONCE in ra:
                self._nonce = ra[A_NONCE]
                if A_REALM in ra:
                    self._realm = ra[A_REALM].decode(errors="replace")
                self._key = long_term_key(self.spec.username, self._realm, self.spec.password)
                continue
            raise TurnError(f"TURN error {code}: {err[4:].decode(errors='replace')}")
        raise TurnError("TURN authentication failed")

    async def _allocate(self) -> None:
        ra = await self._request(ALLOCATE, [(A_TRANSPORT, b"\x11\x00\x00\x00"), (A_LIFETIME, struct.pack("!I", 600))])
        txid = ra.get(-1, b"\x00" * 12)
        relayed = _parse_xor(ra.get(A_RELAYED, b""), txid)
        if relayed is None:
            raise TurnError("the allocation carried no relayed address")
        self.relayed = relayed
        self.mapped = _parse_xor(ra.get(A_XOR_MAPPED, b""), txid)
        if A_LIFETIME in ra:
            self.lifetime = struct.unpack("!I", ra[A_LIFETIME])[0]

    async def _refresher(self) -> None:
        try:
            while not self.closed:
                await asyncio.sleep(max(30.0, min(self.lifetime / 2, 240.0)))
                await self._request(REFRESH, [(A_LIFETIME, struct.pack("!I", 600))])
                now = asyncio.get_running_loop().time()
                for ip in list(self._permitted):
                    await self._permit(ip)
                    self._permitted[ip] = now
                for (ip, port), ch in list(self._channels.items()):
                    await self._request(
                        CHANNEL_BIND, [(A_CHANNEL, struct.pack("!HH", ch, 0)), (A_PEER, _peer(ip, port))]
                    )
        except (TurnError, OSError, asyncio.CancelledError):
            return

    async def _permit(self, ip: str) -> None:
        await self._request(CREATE_PERMISSION, [(A_PEER, _peer(ip, 0))])

    # the endpoint interface ------------------------------------------------------------------

    def permit(self, addr: Any) -> None:
        """Allow traffic from (and bind a channel to) a peer address."""
        ip, port = str(addr[0]).split("%")[0], int(addr[1])
        if self.closed or (":" in ip and self.family == socket.AF_INET):
            return
        loop = asyncio.get_running_loop()
        if ip not in self._permitted:
            self._permitted[ip] = loop.time()
            self._tasks.append(loop.create_task(self._safe(self._permit(ip))))
        if (ip, port) not in self._channels and self._next_channel <= 0x7FFF:
            ch = self._next_channel
            self._next_channel += 1

            async def bind() -> None:
                await self._request(CHANNEL_BIND, [(A_CHANNEL, struct.pack("!HH", ch, 0)), (A_PEER, _peer(ip, port))])
                self._channels[(ip, port)] = ch
                self._by_channel[ch] = (ip, port)

            self._tasks.append(loop.create_task(self._safe(bind())))

    async def _safe(self, coro: Any) -> None:
        try:
            await coro
        except (TurnError, OSError):
            pass

    def send(self, data: bytes, addr: Any) -> None:
        ip, port = str(addr[0]).split("%")[0], int(addr[1])
        if ip not in self._permitted:
            self.permit(addr)
        ch = self._channels.get((ip, port))
        if ch is not None:
            self._raw_send(struct.pack("!HH", ch, len(data)) + data)
        else:
            txid = os.urandom(12)
            self._raw_send(build(SEND, INDICATION, txid, [(A_PEER, _xor_addr(ip, port, txid)), (A_DATA, data)]))

    def close(self) -> None:
        if self.closed:
            return
        try:
            self._raw_send(
                build(
                    REFRESH,
                    0,
                    os.urandom(12),
                    [(A_LIFETIME, b"\x00\x00\x00\x00")]
                    + (
                        [
                            (A_USERNAME, self.spec.username.encode()),
                            (A_REALM, self._realm.encode()),
                            (A_NONCE, self._nonce),
                        ]
                        if self._key
                        else []
                    ),
                    self._key,
                )
            )
        except Exception:
            pass
        self.closed = True
        for t in self._tasks:
            t.cancel()
        if self.transport is not None:
            self.transport.close()
