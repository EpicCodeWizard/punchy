"""A small rendezvous server: an example signaling transport you can host yourself.

It only forwards the few signaling messages of a connect between two members of a room. It
never carries link data (punchy is peer-to-peer only), except that a link that falls back to
the signaling tunnel sends its encrypted records through whatever signaling channel you chose,
this one included.

TCP: ``PUNCHY-SIG1 <room-id>`` joins a two-member room; every later line goes to the other
member (lines sent before the other member joins are kept, up to 256).

UDP on the same port: an optional STUN Binding responder, so a self-hosted setup needs no
public STUN server.
"""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass, field
from typing import Any

from . import stun

log = logging.getLogger("punchy.server")


@dataclass
class _Room:
    members: list[asyncio.StreamWriter] = field(default_factory=list)
    backlog: list[tuple[asyncio.StreamWriter, bytes]] = field(default_factory=list)


class _StunProtocol(asyncio.DatagramProtocol):
    def __init__(self, server: RendezvousServer) -> None:
        self.server = server
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: Any) -> None:
        txid = stun.parse_request(data)
        if txid is not None and self.transport is not None:
            self.server.stun_answers += 1
            try:
                self.transport.sendto(stun.response(txid, (str(addr[0]), int(addr[1]))), addr)
            except OSError:
                pass

    def error_received(self, exc: Exception) -> None:
        pass


class RendezvousServer:
    """Rendezvous (TCP) and STUN (UDP) on ``host:port``.

    ``await server.start()`` binds; ``port`` then holds the real port (pass 0 for any).
    """

    def __init__(
        self,
        host: str = "0.0.0.0",
        port: int = 7600,
        *,
        stun_server: bool = True,
        max_rooms: int = 10000,
    ) -> None:
        self.host = host
        self.port = port
        self.stun_enabled = stun_server
        self.max_rooms = max_rooms
        self._rooms: dict[str, _Room] = {}
        self._tcp: asyncio.AbstractServer | None = None
        self._udp: list[asyncio.DatagramTransport] = []
        self.stun_answers = 0
        self.forwarded_lines = 0
        self.started = 0.0

    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        self._tcp = await asyncio.start_server(self._handle, self.host, self.port, limit=1 << 20)
        self.port = self._tcp.sockets[0].getsockname()[1]
        if self.stun_enabled:
            for host in [self.host] if self.host not in ("0.0.0.0", "") else ["0.0.0.0"]:
                try:
                    t, _ = await loop.create_datagram_endpoint(
                        lambda: _StunProtocol(self), local_addr=(host, self.port)
                    )
                    self._udp.append(t)
                except OSError as e:
                    log.warning("STUN not started on UDP %s:%d: %s", host, self.port, e)
        self.started = time.time()
        log.info("punchy rendezvous on %s:%d (stun=%s)", self.host, self.port, bool(self._udp))

    async def serve_forever(self) -> None:
        if self._tcp is None:
            await self.start()
        assert self._tcp is not None
        async with self._tcp:
            await self._tcp.serve_forever()

    async def close(self) -> None:
        if self._tcp is not None:
            self._tcp.close()
            try:
                await asyncio.wait_for(self._tcp.wait_closed(), 2.0)
            except (asyncio.TimeoutError, Exception):
                pass
        for t in self._udp:
            t.close()
        for room in self._rooms.values():
            for w in room.members:
                w.close()
        self._rooms.clear()

    async def __aenter__(self) -> RendezvousServer:
        await self.start()
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.close()

    async def _handle(self, r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        try:
            line = await asyncio.wait_for(r.readline(), 10.0)
        except (asyncio.TimeoutError, OSError, ValueError):
            w.close()
            return
        parts = line.decode(errors="replace").split()
        try:
            if len(parts) == 2 and parts[0] == "PUNCHY-SIG1":
                await self._signal(parts[1][:64], r, w)
            else:
                w.write(b"ERR unknown service\n")
                w.close()
        except (OSError, asyncio.IncompleteReadError):
            w.close()

    async def _signal(self, room_id: str, r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        room = self._rooms.get(room_id)
        if room is None:
            if len(self._rooms) >= self.max_rooms:
                w.write(b"ERR server full\n")
                w.close()
                return
            room = self._rooms[room_id] = _Room()
        if len(room.members) >= 2:
            w.write(b"ERR room full\n")
            w.close()
            return
        room.members.append(w)
        if len(room.members) == 2:
            for sender, data in room.backlog:
                if sender is not w:
                    w.write(data)
            room.backlog.clear()
        try:
            while True:
                data = await r.readline()
                if not data:
                    break
                self.forwarded_lines += 1
                others = [m for m in room.members if m is not w]
                if others:
                    for o in others:
                        o.write(data)
                elif len(room.backlog) < 256:
                    room.backlog.append((w, data))
        finally:
            if w in room.members:
                room.members.remove(w)
            room.backlog = [(s, d) for s, d in room.backlog if s is not w]
            if not room.members:
                self._rooms.pop(room_id, None)
            w.close()


class RelayServer:
    """A self-hosted punchy relay (``punchy relay``). Off unless you run it and list it in
    ``Config.relays`` as ``punchy://host:port``.

    Two connections that send ``PUNCHY-RELAY1 <token>`` with the same token are paired, both
    get ``OK``, and bytes are copied both ways. The token is a hash of both peers' ephemeral
    keys; the relay sees only punchy's encrypted records.
    """

    def __init__(self, host: str = "0.0.0.0", port: int = 7601, *, max_pairs: int = 1000, wait: float = 30.0) -> None:
        self.host = host
        self.port = port
        self.max_pairs = max_pairs
        self.wait = wait
        self._waiting: dict[str, tuple[asyncio.StreamReader, asyncio.StreamWriter, asyncio.Future[None]]] = {}
        self._pairs = 0
        self._tcp: asyncio.AbstractServer | None = None
        self.relayed_bytes = 0

    async def start(self) -> None:
        self._tcp = await asyncio.start_server(self._handle, self.host, self.port)
        self.port = self._tcp.sockets[0].getsockname()[1]
        log.info("punchy relay on %s:%d", self.host, self.port)

    async def serve_forever(self) -> None:
        if self._tcp is None:
            await self.start()
        assert self._tcp is not None
        async with self._tcp:
            await self._tcp.serve_forever()

    async def close(self) -> None:
        if self._tcp is not None:
            self._tcp.close()
        for _, w, f in self._waiting.values():
            w.close()
            if not f.done():
                f.set_result(None)
        self._waiting.clear()

    async def __aenter__(self) -> RelayServer:
        await self.start()
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.close()

    async def _handle(self, r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        try:
            line = await asyncio.wait_for(r.readline(), 10.0)
        except (asyncio.TimeoutError, OSError, ValueError):
            w.close()
            return
        parts = line.decode(errors="replace").split()
        if len(parts) != 2 or parts[0] != "PUNCHY-RELAY1":
            w.write(b"ERR unknown service\n")
            w.close()
            return
        token = parts[1][:128]
        other = self._waiting.pop(token, None)
        if other is None:
            if self._pairs >= self.max_pairs:
                w.write(b"ERR relay full\n")
                w.close()
                return
            fut: asyncio.Future[None] = asyncio.get_running_loop().create_future()
            self._waiting[token] = (r, w, fut)
            try:
                await asyncio.wait_for(asyncio.shield(fut), self.wait)
            except asyncio.TimeoutError:
                if self._waiting.get(token, (None, None, None))[1] is w:
                    self._waiting.pop(token, None)
                    w.write(b"ERR no peer\n")
                    w.close()
            return
        r1, w1, f1 = other
        self._pairs += 1
        try:
            w.write(b"OK\n")
            w1.write(b"OK\n")
            await asyncio.gather(self._pipe(r, w1), self._pipe(r1, w))
        finally:
            self._pairs -= 1
            if not f1.done():
                f1.set_result(None)
            w.close()
            w1.close()

    async def _pipe(self, r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        try:
            while True:
                data = await r.read(1 << 16)
                if not data:
                    break
                self.relayed_bytes += len(data)
                w.write(data)
                await w.drain()
        except (OSError, ConnectionError):
            pass
        finally:
            try:
                w.write_eof()
            except (OSError, RuntimeError, NotImplementedError):
                pass
