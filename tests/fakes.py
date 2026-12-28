"""Small fake servers so router and relay methods can be tested on loopback."""

from __future__ import annotations

import asyncio
import socket
import struct
from typing import Any

from punchy import turn


class FakeGateway(asyncio.DatagramProtocol):
    """Answers NAT-PMP and PCP on one UDP port, mapping every port to itself on 127.0.0.1."""

    def __init__(self) -> None:
        self.transport: asyncio.DatagramTransport | None = None
        self.maps: list[tuple[str, int]] = []
        self.port = 0

    @classmethod
    async def start(cls) -> FakeGateway:
        loop = asyncio.get_running_loop()
        g = cls()
        t, _ = await loop.create_datagram_endpoint(lambda: g, local_addr=("127.0.0.1", 0))
        g.port = t.get_extra_info("sockname")[1]
        return g

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: Any) -> None:
        assert self.transport is not None
        if data[:1] == b"\x00":  # NAT-PMP
            op = data[1]
            if op == 0:
                self.transport.sendto(struct.pack("!BBHI", 0, 128, 0, 1) + socket.inet_aton("127.0.0.1"), addr)
            elif op in (1, 2) and len(data) >= 12:
                _, _, _, priv, _pub, life = struct.unpack("!BBHHHI", data[:12])
                self.maps.append(("natpmp", priv))
                self.transport.sendto(struct.pack("!BBHIHHI", 0, 128 + op, 0, 1, priv, priv, life), addr)
        elif data[:1] == b"\x02" and len(data) >= 24:  # PCP
            op = data[1]
            if op == 0:
                self.transport.sendto(b"\x02\x80\x00\x00" + b"\x00" * 20, addr)
            elif op == 1 and len(data) >= 60:
                life = data[4:8]
                nonce = data[24:36]
                proto = data[36]
                internal = struct.unpack("!H", data[40:42])[0]
                self.maps.append(("pcp", internal))
                ext = b"\x00" * 10 + b"\xff\xff" + socket.inet_aton("127.0.0.1")
                resp = b"\x02\x81\x00\x00" + life + b"\x00\x00\x00\x01" + b"\x00" * 12
                resp += nonce + bytes([proto, 0, 0, 0]) + struct.pack("!HH", internal, internal) + ext
                self.transport.sendto(resp, addr)

    def close(self) -> None:
        if self.transport is not None:
            self.transport.close()


class FakeIgd:
    """A UPnP internet gateway's description and SOAP control on a local HTTP port."""

    def __init__(self) -> None:
        self.server: asyncio.AbstractServer | None = None
        self.port = 0
        self.added: list[str] = []

    async def start(self) -> FakeIgd:
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    @property
    def location(self) -> str:
        return f"http://127.0.0.1:{self.port}/desc.xml"

    async def _handle(self, r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        head = await r.readuntil(b"\r\n\r\n")
        text = head.decode()
        ln = 0
        for line in text.split("\r\n"):
            if line.lower().startswith("content-length:"):
                ln = int(line.split(":")[1])
        body = (await r.readexactly(ln)).decode() if ln else ""
        st = "urn:schemas-upnp-org:service:WANIPConnection:1"
        if text.startswith("GET"):
            out = (
                f"<root><device><serviceList><service><serviceType>{st}</serviceType>"
                "<controlURL>/ctl</controlURL></service></serviceList></device></root>"
            )
        elif "GetExternalIPAddress" in text:
            out = "<s:Envelope><s:Body><u:R><NewExternalIPAddress>127.0.0.1</NewExternalIPAddress></u:R></s:Body></s:Envelope>"
        else:
            self.added.append(body)
            out = "<s:Envelope><s:Body/></s:Envelope>"
        w.write(f"HTTP/1.0 200 OK\r\nContent-Length: {len(out)}\r\n\r\n{out}".encode())
        await w.drain()
        w.close()

    def close(self) -> None:
        if self.server is not None:
            self.server.close()


class _Alloc:
    def __init__(self, server: FakeTurn, reply: Any) -> None:
        self.server = server
        self.reply = reply
        self.relay: asyncio.DatagramTransport | None = None
        self.channels: dict[int, tuple[str, int]] = {}
        self.by_peer: dict[tuple[str, int], int] = {}


class FakeTurn:
    """A minimal TURN server (no authentication) over UDP or TCP, relaying on 127.0.0.1."""

    def __init__(self, transport: str = "udp") -> None:
        self.kind = transport
        self.port = 0
        self._udp: asyncio.DatagramTransport | None = None
        self._tcp: asyncio.AbstractServer | None = None
        self.allocs: dict[Any, _Alloc] = {}
        self.relayed = 0

    async def start(self) -> FakeTurn:
        loop = asyncio.get_running_loop()
        me = self
        if self.kind == "udp":

            class P(asyncio.DatagramProtocol):
                def connection_made(self, t: asyncio.BaseTransport) -> None:
                    me._udp = t  # type: ignore[assignment]

                def datagram_received(self, data: bytes, addr: Any) -> None:
                    asyncio.ensure_future(me._client(addr, data, lambda d, a=addr: me._udp.sendto(d, a)))  # type: ignore[union-attr]

            t, _ = await loop.create_datagram_endpoint(P, local_addr=("127.0.0.1", 0))
            self.port = t.get_extra_info("sockname")[1]
        else:

            async def handle(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
                key = id(w)
                buf = b""
                while True:
                    chunk = await r.read(65536)
                    if not chunk:
                        break
                    buf += chunk
                    while len(buf) >= 4:
                        if buf[0] >= 0x40:
                            ln = struct.unpack("!H", buf[2:4])[0]
                            total = 4 + ln + (-ln % 4)
                        else:
                            total = 20 + struct.unpack("!H", buf[2:4])[0]
                        if len(buf) < total:
                            break
                        msg, buf = buf[:total], buf[total:]
                        await self._client(key, msg, w.write)

            self._tcp = await asyncio.start_server(handle, "127.0.0.1", 0)
            self.port = self._tcp.sockets[0].getsockname()[1]
        return self

    async def _client(self, key: Any, data: bytes, reply: Any) -> None:
        if data[0] >= 0x40:
            a = self.allocs.get(key)
            if a is not None and a.relay is not None:
                ch, ln = struct.unpack("!HH", data[:4])
                peer = a.channels.get(ch)
                if peer:
                    self.relayed += 1
                    a.relay.sendto(data[4 : 4 + ln], peer)
            return
        p = turn.parse(data)
        if p is None:
            return
        mtype, txid, attrs = p
        method = mtype & 0x3EEF
        if mtype == (turn.SEND | turn.INDICATION):
            a = self.allocs.get(key)
            peer = turn._parse_xor(attrs.get(turn.A_PEER, b""), txid)
            if a is not None and a.relay is not None and peer is not None:
                self.relayed += 1
                a.relay.sendto(attrs.get(turn.A_DATA, b""), peer)
            return
        if method == turn.ALLOCATE:
            a = _Alloc(self, reply)
            self.allocs[key] = a
            loop = asyncio.get_running_loop()
            srv = self

            class R(asyncio.DatagramProtocol):
                def datagram_received(self, d: bytes, peer: Any) -> None:
                    srv.relayed += 1
                    ch = a.by_peer.get((peer[0], peer[1]))
                    if ch is not None:
                        pad = b"\x00" * (-len(d) % 4) if srv.kind == "tcp" else b""
                        a.reply(struct.pack("!HH", ch, len(d)) + d + pad)
                    else:
                        t2 = turn.os.urandom(12)
                        a.reply(
                            turn.build(
                                turn.DATA,
                                turn.INDICATION,
                                t2,
                                [(turn.A_PEER, turn._xor_addr(peer[0], peer[1], t2)), (turn.A_DATA, d)],
                            )
                        )

            a.relay, _ = await loop.create_datagram_endpoint(R, local_addr=("127.0.0.1", 0))
            rport = a.relay.get_extra_info("sockname")[1]
            reply(
                turn.build(
                    turn.ALLOCATE,
                    turn.SUCCESS,
                    txid,
                    [
                        (turn.A_RELAYED, turn._xor_addr("127.0.0.1", rport, txid)),
                        (turn.A_XOR_MAPPED, turn._xor_addr("127.0.0.1", 1, txid)),
                        (turn.A_LIFETIME, struct.pack("!I", 600)),
                    ],
                )
            )
        elif method == turn.CHANNEL_BIND:
            a = self.allocs.get(key)
            ch = struct.unpack("!H", attrs.get(turn.A_CHANNEL, b"\x00\x00")[:2])[0]
            peer = turn._parse_xor(attrs.get(turn.A_PEER, b""), txid)
            if a is not None and peer is not None:
                a.channels[ch] = peer
                a.by_peer[peer] = ch
            reply(turn.build(turn.CHANNEL_BIND, turn.SUCCESS, txid, []))
        elif method in (turn.CREATE_PERMISSION, turn.REFRESH):
            reply(turn.build(method, turn.SUCCESS, txid, []))

    def close(self) -> None:
        if self._udp is not None:
            self._udp.close()
        if self._tcp is not None:
            self._tcp.close()
        for a in self.allocs.values():
            if a.relay is not None:
                a.relay.close()
