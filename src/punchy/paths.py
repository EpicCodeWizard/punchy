"""Paths: one verified way to the peer, over UDP or TCP.

UDP packet::

    0xD1 | cid (8) | packet number (8) | AEAD(kind | body)

The header is the AEAD's associated data; the nonce is the packet number. ``cid`` is the
sender's path id: the receiver derives the key from it, so a packet from an unknown address
still authenticates (peer-reflexive paths, NAT rebinding).

TCP connection: ``PNCH 0x01 cid(8)`` from each side, then records ``len(4) | AEAD(items)``
with a counter nonce. Items are ``kind(1) | len(4) | body``; the first must be AUTH.
"""

from __future__ import annotations

import asyncio
import os
import socket
import struct
import time
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from cryptography.exceptions import InvalidTag

from . import crypto
from .netinfo import AddrTuple, addr_key
from .reliable import K_ACK, K_DATA, Reliable
from .udp import PACKET_MARK, UdpEndpoint

if TYPE_CHECKING:
    from .crypto import Aead, KeySchedule

K_CHECK = 1
K_CHECK_ACK = 2
K_DGRAM = 5
K_PING = 6
K_PONG = 7
K_CLOSE = 8
K_PROBE = 9
K_PROBE_ACK = 10

HEADER_LEN = 17
OVERHEAD = HEADER_LEN + crypto.TAG_LEN
MAX_FRAME = (1 << 20) + 64
_MARK = bytes([PACKET_MARK])
_LEN = struct.Struct("!I")
_ITEM = struct.Struct("!BI")
_TS = struct.Struct("!d")
clock = time.perf_counter
"""High-resolution clock for RTT stamps (loop.time() ticks at 15.6 ms on Windows before 3.13)."""


class LinkHooks:
    """What a path calls on its link. :class:`punchy.session.Link` implements it."""

    def _on_frame(self, path: Path, frame: bytes) -> None: ...

    def _on_datagram(self, path: Path, data: bytes) -> None: ...

    def _path_dead(self, path: Path) -> None: ...

    def _wake_writers(self) -> None: ...


class FrameReader:
    """Splits a byte stream into ``len(4) | frame`` frames."""

    __slots__ = ("_buf", "_on_frame", "failed")

    def __init__(self, on_frame: Callable[[bytes], None]) -> None:
        self._buf = bytearray()
        self._on_frame = on_frame
        self.failed = False

    def feed(self, data: bytes | bytearray) -> None:
        buf = self._buf
        buf += data
        i = 0
        n = len(buf)
        while n - i >= 4:
            ln = _LEN.unpack_from(buf, i)[0]
            if ln > MAX_FRAME:
                self.failed = True
                buf.clear()
                return
            if n - i - 4 < ln:
                break
            frame = bytes(buf[i + 4 : i + 4 + ln])
            i += 4 + ln
            self._on_frame(frame)
            if self.failed:
                return
        if i:
            del buf[:i]


class Path:
    """A verified way to the peer. Subclasses: :class:`UdpPath`, :class:`TcpPath`, and the QUIC
    and WebRTC paths in :mod:`punchy.quic` and :mod:`punchy.webrtc`."""

    kind = "?"

    def __init__(self, link: LinkHooks, method: str) -> None:
        self.link = link
        self.method = method
        self.validated = False
        self.dead = False
        self.rtt: float | None = None
        self.min_rtt: float | None = None
        self._min_rtt_at = 0.0
        loop = asyncio.get_running_loop()
        self._loop = loop
        self.last_rx = loop.time()
        self.last_ping = 0.0
        self.created = loop.time()
        self.bytes_sent = 0
        self.bytes_received = 0

    @property
    def is_tunnel(self) -> bool:
        """True for the last-resort path over the signaling channel (and WebRTC via TURN)."""
        return self.method == "tunnel"

    def send_frame(self, frame: bytes) -> None:
        raise NotImplementedError

    def send_datagram(self, data: bytes) -> None:
        raise NotImplementedError

    def writable(self) -> bool:
        return True

    def ping(self) -> None:
        raise NotImplementedError

    def close(self, reason: str = "") -> None:
        raise NotImplementedError

    @property
    def max_datagram(self) -> int:
        return 65000

    def local_text(self) -> str:
        return ""

    def remote_text(self) -> str:
        return ""

    def _rtt_sample(self, r: float) -> None:
        if r <= 0:
            return
        self.rtt = r if self.rtt is None else 0.8 * self.rtt + 0.2 * r
        now = self._loop.time()
        # windowed minimum: what the path can do when idle, not how loaded it is right now
        if self.min_rtt is None or r < self.min_rtt or now - self._min_rtt_at > 30.0:
            self.min_rtt = r
            self._min_rtt_at = now

    def _die(self) -> None:
        if not self.dead:
            self.dead = True
            self.link._path_dead(self)

    def __repr__(self) -> str:
        rtt = f"{self.rtt * 1000:.2f}ms" if self.rtt is not None else "?"
        return f"<{type(self).__name__} {self.method} {self.remote_text()} rtt={rtt}{' dead' if self.dead else ''}>"


def fmt_addr(addr: Any) -> str:
    if not addr:
        return ""
    ip = str(addr[0])
    return f"[{ip}]:{addr[1]}" if ":" in ip else f"{ip}:{addr[1]}"


class SendState:
    """A sending path id: its cipher and packet counter (shared by everything sent with it)."""

    __slots__ = ("aead", "cid", "pn")

    def __init__(self, keys: KeySchedule) -> None:
        self.cid = crypto.new_cid()
        self.aead = keys.send_aead(self.cid)
        self.pn = 0

    def seal(self, plain: bytes) -> bytes:
        pn = self.pn
        self.pn = pn + 1
        header = _MARK + self.cid + pn.to_bytes(8, "big")
        return header + self.aead.encrypt(pn.to_bytes(12, "big"), plain, header)


class RecvState:
    """One peer path id as seen on one local socket: cipher, replay window, path."""

    __slots__ = ("aead", "bitmap", "highest", "path")
    WINDOW = 2048
    _MASK = (1 << 2048) - 1

    def __init__(self, aead: Aead, path: UdpPath) -> None:
        self.aead = aead
        self.path = path
        self.highest = -1
        self.bitmap = 0

    def seen(self, pn: int) -> bool:
        if pn > self.highest:
            return False
        off = self.highest - pn
        return off >= self.WINDOW or bool(self.bitmap >> off & 1)

    def mark(self, pn: int) -> None:
        if pn > self.highest:
            shift = pn - self.highest
            self.bitmap = 1 if shift >= self.WINDOW else ((self.bitmap << shift) | 1) & self._MASK
            self.highest = pn
        else:
            self.bitmap |= 1 << (self.highest - pn)


class UdpPath(Path):
    """A path over one local UDP socket to one remote address."""

    kind = "udp"

    def __init__(
        self,
        mux: UdpMux,
        ep: UdpEndpoint,
        remote: AddrTuple,
        send: SendState,
        method: str,
    ) -> None:
        super().__init__(mux.link, method)
        self.mux = mux
        self.ep = ep
        self.remote = remote
        self._remote_raw: Any = remote
        self.send = send
        self.max_packet: int = int(mux.cfg.max_packet)
        self._arq: Reliable | None = None
        self._reader = FrameReader(self._on_stream_frame)
        self.method_hint: str | None = None
        self.peer_cid: bytes | None = None

    @property
    def max_datagram(self) -> int:
        return self.max_packet - OVERHEAD - 1

    def _send_plain(self, plain: bytes) -> None:
        pkt = self.send.seal(plain)
        self.bytes_sent += len(pkt)
        self.ep.send(pkt, self.remote)

    def arq(self) -> Reliable:
        a = self._arq
        if a is None:
            cfg = self.mux.cfg
            a = self._arq = Reliable(
                self._loop,
                self._send_plain,
                self._reader.feed,
                mss=self.max_packet - OVERHEAD - 9,
                cc=cfg.congestion,
                fixed_window=cfg.fixed_window,
                initial_rtt=self.rtt,
                on_dead=self._arq_dead,
                on_drain=self.link._wake_writers,
            )
        return a

    def _arq_dead(self) -> None:
        self.close("retransmission limit")

    def _on_stream_frame(self, frame: bytes) -> None:
        self.link._on_frame(self, frame)

    def send_frame(self, frame: bytes) -> None:
        if not self.dead:
            self.arq().write(_LEN.pack(len(frame)) + frame)

    def send_datagram(self, data: bytes) -> None:
        if not self.dead:
            self._send_plain(b"\x05" + data)

    def writable(self) -> bool:
        a = self._arq
        return a is None or a.unsent < (1 << 20)

    def ping(self) -> None:
        if not self.dead:
            self._send_plain(b"\x06" + _TS.pack(clock()))

    def on_plain(self, plain: bytes, now: float, size: int) -> None:
        self.last_rx = now
        self.bytes_received += size
        k = plain[0]
        if not self.validated and k in (K_DATA, K_DGRAM, K_PING) and self.mux.agent is not None:
            # the peer only sends data on a path after our answer to its check reached it, so
            # this path works both ways even if our own checks on it were lost
            self.mux.agent.on_peer_validated(self)
        if k == K_DATA:
            self.arq().on_data(plain)
            if self._reader.failed:
                self.close("bad frame")
        elif k == K_ACK:
            if self._arq is not None:
                self._arq.on_ack(plain)
        elif k == K_DGRAM:
            self.link._on_datagram(self, plain[1:])
        elif k == K_PING:
            self._send_plain(b"\x07" + plain[1:9])
        elif k == K_PONG:
            if len(plain) >= 9:
                self._rtt_sample(clock() - _TS.unpack_from(plain, 1)[0])
        elif k == K_CLOSE:
            self.close("closed by peer", notify_peer=False)
        elif k == K_PROBE:
            if len(plain) >= 5:
                self._send_plain(b"\x0a" + plain[1:5])
        elif k == K_PROBE_ACK:
            if len(plain) >= 5:
                size = int.from_bytes(plain[1:5], "big")
                if size > self.max_packet:
                    self.max_packet = size
                    if self._arq is not None:
                        self._arq.set_mss(size - OVERHEAD - 9)

    async def probe_size(self, sizes: tuple[int, ...]) -> int:
        """Raise the packet size: send padded probes and keep the largest that gets an answer.

        Larger datagrams mean fewer sends and fewer encryptions per byte. Without a
        don't-fragment flag a probe may arrive fragmented, so callers only probe sizes that are
        safe for the path (loopback: up to 60 KB; a LAN: a full Ethernet payload)."""
        for _ in range(3):
            for size in sizes:
                if size > self.max_packet and not self.dead:
                    pad = size - OVERHEAD - 5
                    if pad > 0:
                        self._send_plain(b"\x09" + size.to_bytes(4, "big") + bytes(pad))
            await asyncio.sleep(0.05)
            if self.max_packet >= max(sizes):
                break
        return self.max_packet

    def migrate(self, addr: Any) -> None:
        """The peer's address changed (NAT rebinding or a new interface)."""
        old = addr_key(self.remote)
        new = addr_key(addr)
        self._remote_raw = addr
        if old == new:
            return
        self.mux.by_addr.pop((id(self.ep), old), None)
        self.mux.by_addr[(id(self.ep), new)] = self
        self.remote = addr
        self.mux.migrations += 1

    def close(self, reason: str = "", notify_peer: bool = True) -> None:
        if self.dead:
            return
        if notify_peer and self.validated:
            try:
                self._send_plain(b"\x08" + reason.encode()[:100])
            except Exception:
                pass
        if self._arq is not None:
            self._arq.close()
        self._die()

    def local_text(self) -> str:
        return f"udp:{self.ep.local_port}"

    def remote_text(self) -> str:
        return fmt_addr(self.remote)

    @property
    def retransmits(self) -> int:
        return self._arq.retransmits if self._arq else 0


class UdpMux:
    """Routes authenticated UDP packets to paths and runs connectivity checks."""

    def __init__(self, keys: KeySchedule, link: LinkHooks, cfg: Any, agent: Any) -> None:
        self.keys = keys
        self.link = link
        self.cfg = cfg
        self.agent = agent
        self.recv: dict[tuple[int, bytes], RecvState] = {}
        self.by_addr: dict[tuple[int, tuple[str, int, int]], UdpPath] = {}
        self.txns: dict[bytes, tuple[UdpPath | None, str, float]] = {}
        self.migrations = 0
        self.foreign: Callable[[UdpEndpoint, bytes, Any], bool] | None = None
        self._loop = asyncio.get_running_loop()

    def path_for(self, ep: UdpEndpoint, addr: AddrTuple, method: str | None = None) -> UdpPath:
        key = (id(ep), addr_key(addr))
        p = self.by_addr.get(key)
        if p is None:
            p = UdpPath(self, ep, addr, SendState(self.keys), method or "udp-prflx")
            self.by_addr[key] = p
        if method and p.method_hint is None:
            p.method_hint = method
            if not p.validated:
                p.method = method
        return p

    def send_check(self, path: UdpPath, method: str) -> None:
        txn = os.urandom(8)
        self.txns[txn] = (path, method, clock())
        path._send_plain(b"\x01" + txn)

    def send_raw_check(self, ep: UdpEndpoint, addr: AddrTuple, method: str, state: SendState) -> None:
        """A check to an address with no path of its own (broadcast, spray, prediction)."""
        txn = os.urandom(8)
        self.txns[txn] = (None, method, clock())
        ep.send(state.seal(b"\x01" + txn), addr)

    def on_packet(self, ep: UdpEndpoint, data: bytes, addr: Any) -> None:
        n = len(data)
        if n < OVERHEAD + 1:
            return
        cid = data[1:9]
        pn = int.from_bytes(data[9:17], "big")
        key = (id(ep), cid)
        rs = self.recv.get(key)
        mv = memoryview(data)
        if rs is None:
            aead = self.keys.recv_aead(cid)
            try:
                plain = aead.decrypt(pn.to_bytes(12, "big"), mv[HEADER_LEN:], mv[:HEADER_LEN])
            except InvalidTag:
                if self.foreign is not None:
                    self.foreign(ep, data, addr)
                return
            k = addr_key(addr)
            path = self.by_addr.get((id(ep), k))
            if path is None or (path.peer_cid is not None and path.peer_cid != cid):
                # one local path per peer path id: each peer path runs its own ARQ sequence
                # numbers, so two of them must never share one receiver
                hint = self.agent.method_for_addr(k) if self.agent is not None else None
                new_path = UdpPath(self, ep, addr, SendState(self.keys), hint or "udp-prflx")
                new_path.method_hint = hint
                if path is None or path.dead:
                    self.by_addr[(id(ep), k)] = new_path
                path = new_path
            if path.peer_cid is None:
                path.peer_cid = cid
            rs = RecvState(aead, path)
            self.recv[key] = rs
            rs.mark(pn)
        else:
            if rs.seen(pn):
                return
            try:
                plain = rs.aead.decrypt(pn.to_bytes(12, "big"), mv[HEADER_LEN:], mv[:HEADER_LEN])
            except InvalidTag:
                return
            fresh = pn > rs.highest
            rs.mark(pn)
            path = rs.path
            if path.dead:
                return
            if addr != path._remote_raw and fresh:
                path.migrate(addr)
        if not plain:
            return
        k0 = plain[0]
        if k0 == K_CHECK:
            self._on_check(path, plain, addr)
        elif k0 == K_CHECK_ACK:
            self._on_check_ack(path, plain)
        else:
            path.on_plain(plain, self._loop.time(), n)

    def _on_check(self, path: UdpPath, plain: bytes, addr: Any) -> None:
        if len(plain) < 9:
            return
        path.last_rx = self._loop.time()
        ip = str(addr[0]).split("%", 1)[0].encode()
        path._send_plain(b"\x02" + plain[1:9] + bytes([len(ip)]) + ip + struct.pack("!H", addr[1]))
        if self.agent is not None:
            self.agent.on_inbound_check(path)

    def _on_check_ack(self, path: UdpPath, plain: bytes) -> None:
        if len(plain) < 9:
            return
        path.last_rx = self._loop.time()
        now = clock()
        entry = self.txns.pop(plain[1:9], None)
        if entry is None:
            return
        _tpath, method, sent_at = entry
        observed: tuple[str, int] | None = None
        if len(plain) > 10:
            ln = plain[9]
            try:
                ip = plain[10 : 10 + ln].decode()
                port = struct.unpack_from("!H", plain, 10 + ln)[0]
                observed = (ip, port)
            except (UnicodeDecodeError, struct.error):
                observed = None
        if self.agent is not None:
            self.agent.on_check_ack(path, method, now - sent_at, observed)

    def close(self) -> None:
        for p in list(self.by_addr.values()):
            if not p.dead:
                p.close("link closed")
        self.txns.clear()


class TcpPath(asyncio.Protocol, Path):
    """A path over one TCP connection, or over any ordered byte pipe (see :mod:`punchy.transport`)."""

    kind = "tcp"
    FLUSH_AT = 65536

    def __init__(
        self,
        link: LinkHooks,
        method: str,
        keys_fn: Callable[[], KeySchedule | None],
        wait_keys: Callable[[Callable[[], None]], None],
    ) -> None:
        Path.__init__(self, link, method)
        self._keys_fn = keys_fn
        self._wait_keys = wait_keys
        self.transport: asyncio.Transport | None = None
        self.cid = crypto.new_cid()
        self._send_aead: Aead | None = None
        self._recv_aead: Aead | None = None
        self._tx = 0
        self._rx = 0
        self._buf = bytearray()
        self._state = "preface"
        self._started = False
        self._pending: list[bytes] = []
        self._pending_size = 0
        self._flush_handle: asyncio.Handle | None = None
        self._paused = False
        self.ready: asyncio.Future[TcpPath | None] = self._loop.create_future()
        self.fail_reason = ""
        self.local: Any = None
        self.remote: Any = None
        self.tls_transport: Any = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]
        sock = transport.get_extra_info("socket")
        if sock is not None:
            try:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
        self.local = transport.get_extra_info("sockname")
        self.remote = transport.get_extra_info("peername")
        try:
            self.transport.set_write_buffer_limits(high=4 << 20)  # type: ignore[union-attr]
        except Exception:
            pass
        self._start()

    def _start(self) -> None:
        if self._started or self.transport is None or self.dead:
            return
        keys = self._keys_fn()
        if keys is None:
            self._wait_keys(self._start)
            return
        self._started = True
        self._send_aead = keys.send_aead(self.cid)
        self.transport.write(b"PNCH\x01" + self.cid)
        self._queue(1, b"punchy")
        self._flush()
        if self._buf:
            self._process()

    def _fail(self, reason: str) -> None:
        self.fail_reason = reason
        if not self.ready.done():
            self.ready.set_result(None)
        if self.transport is not None:
            self.transport.close()
        if self.validated:
            self._die()
        else:
            self.dead = True

    def data_received(self, data: bytes) -> None:
        self.bytes_received += len(data)
        self._buf += data
        self._process()

    def _process(self) -> None:
        buf = self._buf
        if not self._started:
            return
        if self._state == "preface":
            if len(buf) < 13:
                return
            if bytes(buf[:5]) != b"PNCH\x01":
                self._fail("not a punchy peer")
                return
            keys = self._keys_fn()
            if keys is None:  # pragma: no cover - _started implies keys
                return
            self._recv_aead = keys.recv_aead(bytes(buf[5:13]))
            del buf[:13]
            self._state = "records"
        aead = self._recv_aead
        if aead is None:
            return
        i = 0
        n = len(buf)
        while n - i >= 4:
            ln = _LEN.unpack_from(buf, i)[0]
            if ln > MAX_FRAME + 4096 or ln < crypto.TAG_LEN:
                self._fail("bad record length")
                return
            if n - i - 4 < ln:
                break
            with memoryview(buf) as mv:
                try:
                    plain = aead.decrypt(self._rx.to_bytes(12, "big"), mv[i + 4 : i + 4 + ln], mv[i : i + 4])
                except InvalidTag:
                    plain = None
            if plain is None:
                self._fail("authentication failed")
                return
            self._rx += 1
            i += 4 + ln
            self._items(plain)
            if self.dead:
                return
        if i:
            del buf[:i]

    def _items(self, plain: bytes) -> None:
        off = 0
        n = len(plain)
        while n - off >= 5:
            kind, ln = _ITEM.unpack_from(plain, off)
            off += 5
            body = plain[off : off + ln]
            off += ln
            if not self.validated:
                if kind != 1:
                    self._fail("no auth item")
                    return
                self.validated = True
                self.last_rx = self._loop.time()
                if not self.ready.done():
                    self.ready.set_result(self)
                continue
            if kind == 2:
                self.link._on_frame(self, body)
            elif kind == 3:
                self.link._on_datagram(self, body)
            elif kind == 4:
                self._queue(5, body)
            elif kind == 5:
                if len(body) >= 8:
                    self._rtt_sample(clock() - _TS.unpack_from(body, 0)[0])
            elif kind == 6:
                self.close("closed by peer")
                return
            if self.dead:
                return
        self.last_rx = self._loop.time()

    def connection_lost(self, exc: Exception | None) -> None:
        if not self.ready.done():
            self.fail_reason = self.fail_reason or (str(exc) if exc else "connection closed")
            self.ready.set_result(None)
        if self._flush_handle is not None:
            self._flush_handle.cancel()
            self._flush_handle = None
        if self.validated:
            self._die()
        self.dead = True

    def pause_writing(self) -> None:
        self._paused = True

    def resume_writing(self) -> None:
        self._paused = False
        self.link._wake_writers()

    def _queue(self, kind: int, body: bytes) -> None:
        self._pending.append(_ITEM.pack(kind, len(body)))
        self._pending.append(body)
        self._pending_size += 5 + len(body)
        if self._pending_size >= self.FLUSH_AT:
            self._flush()
        elif self._flush_handle is None:
            self._flush_handle = self._loop.call_soon(self._flush)

    def _flush(self) -> None:
        self._flush_handle = None
        if not self._pending or self.transport is None or self._send_aead is None:
            return
        plain = b"".join(self._pending)
        self._pending.clear()
        self._pending_size = 0
        hdr = _LEN.pack(len(plain) + crypto.TAG_LEN)
        ct = self._send_aead.encrypt(self._tx.to_bytes(12, "big"), plain, hdr)
        self._tx += 1
        self.bytes_sent += 4 + len(ct)
        self.transport.write(hdr + ct)

    def send_frame(self, frame: bytes) -> None:
        if not self.dead:
            self._queue(2, frame)

    def send_datagram(self, data: bytes) -> None:
        if not self.dead:
            self._queue(3, data)

    def writable(self) -> bool:
        return not self._paused

    def ping(self) -> None:
        if not self.dead and self.validated:
            self._queue(4, _TS.pack(clock()))

    def close(self, reason: str = "") -> None:
        if self.dead:
            return
        if self.validated and self.transport is not None and not self.transport.is_closing():
            self._queue(6, reason.encode()[:100])
            self._flush()
        if self.transport is not None:
            self.transport.close()
        if self.validated:
            self._die()
        else:
            self.dead = True

    def local_text(self) -> str:
        return f"tcp:{fmt_addr(self.local)}"

    def remote_text(self) -> str:
        return fmt_addr(self.remote)
