"""LAN signaling with no server: UDP multicast/broadcast, or a TCP sweep of the local /24.

:class:`LanSignaling` finds the peer by multicast (239.255.77.77) and broadcast, with acked
retransmission. :class:`SweepSignaling` is for networks that filter multicast: every host in
the local /24 is tried on a fixed TCP port. Both pair the first peer that uses the same room.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import os
import socket
import struct
from typing import Any

from .. import netinfo
from ..errors import SignalingError
from .base import Message, Signaling, decode, encode
from .rendezvous import room_id

GROUP4 = "239.255.77.77"
LAN_PORT = 47010
SWEEP_PORT = 47012


class LanSignaling(Signaling):
    """Signaling by UDP multicast and broadcast on the local network.

    Both peers use the same ``room``. Works without any server, as long as the network passes
    multicast or broadcast between the two hosts (many guest and enterprise networks do not:
    use :class:`SweepSignaling` there). The room is hashed; messages are visible on the LAN, so
    use ``Config.psk``.
    """

    def __init__(self, room: str, *, port: int = LAN_PORT, group: str = GROUP4, retry: float = 0.2) -> None:
        self.room = room_id(room)
        self.port = port
        self.group = group
        self.retry = retry
        self.me = os.urandom(6).hex()
        self.peer: str | None = None
        self._seq = 0
        self._recv_next = 0
        self._held: dict[int, Message] = {}
        self._inbox: asyncio.Queue[Message] = asyncio.Queue()
        self._acks: dict[int, asyncio.Event] = {}
        self._transport: asyncio.DatagramTransport | None = None
        self._started = asyncio.Lock()
        self._targets: list[tuple[str, int]] = []

    async def _start(self) -> None:
        async with self._started:
            if self._transport is not None:
                return
            loop = asyncio.get_running_loop()
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if hasattr(socket, "SO_REUSEPORT"):
                try:
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
                except OSError:
                    pass
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            s.bind(("", self.port))
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 1)
            joined = False
            for a in netinfo.local_addresses(include_loopback=True):
                if a.family != socket.AF_INET:
                    continue
                try:
                    mreq = struct.pack("4s4s", socket.inet_aton(self.group), socket.inet_aton(a.ip))
                    s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
                    joined = True
                except OSError:
                    pass
            if not joined:
                try:
                    mreq = struct.pack("4sl", socket.inet_aton(self.group), socket.INADDR_ANY)
                    s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
                except OSError:
                    pass
            s.setblocking(False)
            me = self

            class P(asyncio.DatagramProtocol):
                def datagram_received(self, data: bytes, addr: Any) -> None:
                    me._on(data, addr)

                def error_received(self, exc: Exception) -> None:
                    pass

            self._transport, _ = await loop.create_datagram_endpoint(P, sock=s)
            self._targets = [(self.group, self.port)] + [(b, self.port) for b in netinfo.broadcast_addresses()]

    def _emit(self, obj: dict[str, Any], addr: Any = None) -> None:
        if self._transport is None:
            return
        data = json.dumps(obj, separators=(",", ":")).encode()
        for t in [addr] if addr else self._targets:
            try:
                self._transport.sendto(data, t)
            except OSError:
                pass

    def _on(self, data: bytes, addr: Any) -> None:
        try:
            obj = json.loads(data)
        except ValueError:
            return
        if not isinstance(obj, dict) or obj.get("r") != self.room or obj.get("f") == self.me:
            return
        sender = obj.get("f")
        if obj.get("to") not in (None, self.me):
            return
        if self.peer is None:
            self.peer = sender
        if sender != self.peer:
            return
        if "ack" in obj:
            ev = self._acks.get(obj["ack"])
            if ev is not None:
                ev.set()
            return
        n = obj.get("n")
        if not isinstance(n, int) or not isinstance(obj.get("m"), dict):
            return
        self._emit({"r": self.room, "f": self.me, "to": sender, "ack": n}, addr)
        if n >= self._recv_next and n not in self._held:
            self._held[n] = obj["m"]
            while self._recv_next in self._held:
                self._inbox.put_nowait(self._held.pop(self._recv_next))
                self._recv_next += 1

    async def send(self, msg: Message) -> None:
        await self._start()
        n = self._seq
        self._seq += 1
        ev = self._acks[n] = asyncio.Event()
        try:
            while not ev.is_set():
                self._emit({"r": self.room, "f": self.me, "to": self.peer, "n": n, "m": msg})
                try:
                    await asyncio.wait_for(ev.wait(), self.retry)
                except asyncio.TimeoutError:
                    pass
        finally:
            self._acks.pop(n, None)

    async def recv(self) -> Message:
        await self._start()
        return await self._inbox.get()

    async def close(self) -> None:
        if self._transport is not None:
            self._transport.close()
            self._transport = None


class PeerSocketSignaling(Signaling):
    """Line-JSON signaling over a direct TCP connection between the peers.

    Subclasses supply where to look (:meth:`_targets`). Both sides listen on ``port`` and dial
    what they find; the side whose random nonce is smaller keeps its outbound connection, so
    exactly one connection survives.
    """

    def __init__(
        self, room: str, *, port: int = SWEEP_PORT, peer_port: int | None = None, timeout: float = 30.0
    ) -> None:
        self.room = room_id(room)
        self.port = port
        self.peer_port = peer_port or port
        self.timeout = timeout
        self.nonce = os.urandom(8).hex()
        self._conn: asyncio.Future[tuple[asyncio.StreamReader, asyncio.StreamWriter]] | None = None
        self._server: asyncio.AbstractServer | None = None
        self._task: asyncio.Task[None] | None = None
        self.peer_address: str | None = None

    def _greeting(self) -> bytes:
        return f"PUNCHY-LAN1 {self.room} {self.nonce}\n".encode()

    async def _targets(self) -> list[str]:  # pragma: no cover - abstract
        return []

    async def _ensure(self) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        if self._conn is None:
            loop = asyncio.get_running_loop()
            self._conn = loop.create_future()
            self._server = await asyncio.start_server(self._accept, "0.0.0.0", self.port, reuse_address=True)
            self._task = loop.create_task(self._dial_loop())
        try:
            return await asyncio.wait_for(asyncio.shield(self._conn), self.timeout)
        except asyncio.TimeoutError as e:
            raise SignalingError("no peer found on the local network") from e

    def _won(self, r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        assert self._conn is not None
        if self._conn.done():
            w.close()
            return
        peer = w.get_extra_info("peername")
        self.peer_address = str(peer[0]) if peer else None
        self._conn.set_result((r, w))
        if self._server is not None:
            self._server.close()

    async def _accept(self, r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        try:
            w.write(self._greeting())
            await w.drain()
            line = await asyncio.wait_for(r.readline(), 3.0)
            parts = line.decode(errors="replace").split()
            if len(parts) == 3 and parts[0] == "PUNCHY-LAN1" and parts[1] == self.room and parts[2] < self.nonce:
                self._won(r, w)
                return
        except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError):
            pass
        w.close()

    async def _try(self, ip: str) -> None:
        try:
            r, w = await asyncio.wait_for(asyncio.open_connection(ip, self.peer_port), 0.8)
        except (OSError, asyncio.TimeoutError):
            return
        try:
            line = await asyncio.wait_for(r.readline(), 1.5)
            parts = line.decode(errors="replace").split()
            if len(parts) == 3 and parts[0] == "PUNCHY-LAN1" and parts[1] == self.room and self.nonce < parts[2]:
                w.write(self._greeting())
                await w.drain()
                self._won(r, w)
                return
        except (OSError, asyncio.TimeoutError):
            pass
        w.close()

    async def _dial_loop(self) -> None:
        sem = asyncio.Semaphore(128)

        async def one(ip: str) -> None:
            async with sem:
                if self._conn is not None and not self._conn.done():
                    await self._try(ip)

        while self._conn is not None and not self._conn.done():
            targets = await self._targets()
            await asyncio.gather(*(one(ip) for ip in targets))
            await asyncio.sleep(1.0)

    async def send(self, msg: Message) -> None:
        _, w = await self._ensure()
        w.write(encode(msg).encode() + b"\n")
        await w.drain()

    async def recv(self) -> Message:
        r, _ = await self._ensure()
        line = await r.readline()
        if not line:
            raise SignalingError("peer closed the LAN signaling connection")
        return decode(line)

    async def close(self) -> None:
        if self._task is not None:
            self._task.cancel()
        if self._server is not None:
            self._server.close()
        if self._conn is not None and self._conn.done() and not self._conn.cancelled():
            self._conn.result()[1].close()


class SweepSignaling(PeerSocketSignaling):
    """Finds the peer by trying every address of the local /24 networks on a TCP port.

    For networks that drop multicast and broadcast. Slow-ish (a sweep takes about a second)
    and visible to intrusion detection, so it is opt-in. ``subnets`` limits it, for example
    ``["192.168.1.0/24"]``; by default every local IPv4 /24 is swept (plus loopback, so two
    processes on one host find each other).
    """

    def __init__(
        self,
        room: str,
        *,
        port: int = SWEEP_PORT,
        peer_port: int | None = None,
        subnets: list[str] | None = None,
        timeout: float = 30.0,
    ) -> None:
        super().__init__(room, port=port, peer_port=peer_port, timeout=timeout)
        self.subnets = subnets

    async def _targets(self) -> list[str]:
        nets: list[ipaddress.IPv4Network] = []
        if self.subnets is not None:
            nets = [ipaddress.IPv4Network(s, strict=False) for s in self.subnets]
        else:
            for a in netinfo.local_addresses():
                if a.family == socket.AF_INET and a.type in ("host", "public", "overlay"):
                    n = ipaddress.IPv4Network(f"{a.ip}/24", strict=False)
                    if n not in nets:
                        nets.append(n)
        out = ["127.0.0.1"]
        for n in nets:
            out.extend(str(h) for h in n.hosts())
        return out
