"""The UDP socket wrapper shared by STUN, connectivity checks and data.

One endpoint multiplexes traffic on one port, told apart by the first byte as RFC 7983 and
RFC 9443 do: STUN (0x00-0x03), punchy packets (0x9D, inside the range RFC 9443 leaves to RTP,
which punchy never uses) and QUIC (0x40-0x7F, 0xC0-0xFF) for the optional QUIC backend.
"""

from __future__ import annotations

import asyncio
import socket
import sys
from collections.abc import Callable
from typing import Any

from . import stun
from .netinfo import AddrTuple

PACKET_MARK = 0x9D
_PACKET_BYTE = bytes([PACKET_MARK])

Handler = Callable[["UdpEndpoint", bytes, AddrTuple], None]


def _disable_connreset(sock: socket.socket) -> None:
    """Windows: stop ICMP port-unreachable from surfacing as errors that end reads."""
    if sys.platform != "win32":
        return
    try:
        import ctypes
        from ctypes import wintypes

        SIO_UDP_CONNRESET = 0x9800000C
        flag = wintypes.DWORD(0)
        ret = wintypes.DWORD(0)
        ctypes.windll.ws2_32.WSAIoctl(  # type: ignore[attr-defined]
            sock.fileno(),
            SIO_UDP_CONNRESET,
            ctypes.byref(flag),
            ctypes.sizeof(flag),
            None,
            0,
            ctypes.byref(ret),
            None,
            None,
        )
    except Exception:
        pass


def make_udp_socket(
    family: int, host: str, port: int, *, broadcast: bool = False, reuse: bool = False
) -> socket.socket:
    """A bound, non-blocking UDP socket with large buffers."""
    s = socket.socket(family, socket.SOCK_DGRAM)
    try:
        if family == socket.AF_INET6:
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        if reuse:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        for opt in (socket.SO_RCVBUF, socket.SO_SNDBUF):
            try:
                s.setsockopt(socket.SOL_SOCKET, opt, 4 << 20)
            except OSError:
                pass
        if broadcast and family == socket.AF_INET:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        _disable_connreset(s)
        s.bind((host, port))
        s.setblocking(False)
    except BaseException:
        s.close()
        raise
    return s


class UdpEndpoint(asyncio.DatagramProtocol):
    """One UDP socket. ``handler`` receives punchy packets; STUN answers resolve queries."""

    def __init__(self, family: int) -> None:
        self.family = family
        self.transport: asyncio.DatagramTransport | None = None
        self.handler: Handler | None = None
        self.stun_handler: Callable[[bytes, AddrTuple], None] | None = None
        self.quic_handler: Handler | None = None
        self._stun_waiters: dict[bytes, asyncio.Future[tuple[str, int] | None]] = {}
        self.local_port = 0
        self.closed = False
        self.label = ""
        self._sock: socket.socket | None = None
        self._draining = False
        self._drain = False

    @classmethod
    async def bind(cls, family: int, port: int = 0, *, host: str | None = None, broadcast: bool = False) -> UdpEndpoint:
        """Bind a new endpoint on all addresses of ``family`` (or on ``host``)."""
        loop = asyncio.get_running_loop()
        h = host if host is not None else ("::" if family == socket.AF_INET6 else "0.0.0.0")
        sock = make_udp_socket(family, h, port, broadcast=broadcast)
        ep = cls(family)
        await loop.create_datagram_endpoint(lambda: ep, sock=sock)
        ep.local_port = sock.getsockname()[1]
        ep._sock = sock
        # on the Proactor loop the next overlapped receive is posted before a datagram is handed
        # over, so draining can reorder a few packets; punchy's sequence numbers and the ARQ's
        # reorder window absorb that, and the drain is worth far more than it costs
        ep._drain = True
        return ep

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: Any) -> None:
        self._dispatch(data, addr)
        # drain what else is queued in one go: each datagram the event loop hands over costs a
        # full loop iteration (and an overlapped receive on Windows); a direct non-blocking
        # read is much cheaper. Order across the two readers may change; the protocol does not
        # care (sequence numbers, replay window).
        sock = self._sock
        if sock is None or not self._drain or self._draining or self.closed:
            return
        self._draining = True
        try:
            for _ in range(256):
                try:
                    d, a = sock.recvfrom(65536)
                except (BlockingIOError, InterruptedError):
                    break
                except OSError:
                    break
                self._dispatch(d, a)
                if self.closed:
                    break
        finally:
            self._draining = False

    def _dispatch(self, data: bytes, addr: Any) -> None:
        if not data:
            return
        first = data[0]
        if first == PACKET_MARK:
            h = self.handler
            if h is not None:
                h(self, data, addr)
        elif first & 0x40:
            q = self.quic_handler
            if q is not None:
                q(self, data, addr)
        elif first < 2 and stun.is_stun(data):
            parsed = stun.parse_response(data)
            if parsed is not None:
                fut = self._stun_waiters.pop(parsed[0], None)
                if fut is not None and not fut.done():
                    fut.set_result(parsed[1])
            elif self.stun_handler is not None:
                self.stun_handler(data, addr)

    def error_received(self, exc: Exception) -> None:
        pass

    def connection_lost(self, exc: Exception | None) -> None:
        self.closed = True
        for f in self._stun_waiters.values():
            if not f.done():
                f.set_result(None)
        self._stun_waiters.clear()

    def send(self, data: bytes, addr: AddrTuple) -> None:
        if self.closed:
            return
        sock = self._sock
        if sock is not None:
            # a direct non-blocking send skips the transport's per-call overhead (an
            # overlapped WSASendTo on Windows costs about 30 us); fall back when it would block
            try:
                sock.sendto(data, addr)
                return
            except (BlockingIOError, InterruptedError):
                pass
            except OSError:
                return
        t = self.transport
        if t is None:
            return
        try:
            t.sendto(data, addr)
        except (OSError, ValueError, RuntimeError):
            pass

    async def stun_query(
        self, server: tuple[str, int], waits: tuple[float, ...] = (0.25, 0.5, 1.0)
    ) -> tuple[str, int] | None:
        """Send a Binding request to ``server``; the mapped address, or None on no answer."""
        loop = asyncio.get_running_loop()
        txid, req = stun.request()
        fut: asyncio.Future[tuple[str, int] | None] = loop.create_future()
        self._stun_waiters[txid] = fut
        try:
            for w in waits:
                self.send(req, server)
                try:
                    return await asyncio.wait_for(asyncio.shield(fut), w)
                except asyncio.TimeoutError:
                    continue
            return None
        finally:
            self._stun_waiters.pop(txid, None)

    def close(self) -> None:
        if self.transport is not None and not self.closed:
            self.closed = True
            self.transport.close()
