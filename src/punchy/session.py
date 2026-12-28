"""The link: the data layer over every path to one peer.

Reliable data is numbered at this level (``seq``), independent of the path it travels on. The
receiver orders and de-duplicates by ``seq`` and acknowledges every 256 KiB or 20 ms. So the
sender may move to another path at any moment (a better one appeared, the active one died):
on a death it re-sends whatever the peer has not acknowledged, on the new path.

Inside the sequenced stream: messages (fragmented, flow controlled), streams (opened by either
side, each flow controlled with a credit window) and window updates. Datagrams bypass all of
this and go out on the best UDP path as single packets.
"""

from __future__ import annotations

import asyncio
import json
import os
import statistics
import struct
from collections import deque
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from . import log as _log
from .errors import LinkClosed, StreamReset
from .paths import LinkHooks, Path

if TYPE_CHECKING:
    from .config import Config
    from .crypto import KeySchedule
    from .methods import MethodResult

S_DATA = 0x10
S_ACK = 0x11
S_CLOSE = 0x13
S_SPEED = 0x14
S_SPEED_R = 0x15
S_ECHO = 0x16
S_ECHO_R = 0x17

I_MSG = 1
I_MSG_MORE = 2
I_OPEN = 3
I_DATA = 4
I_FIN = 5
I_RST = 6
I_WIN = 7
I_CTRL = 8

_SEQ_HEAD = struct.Struct("!BQ")
_SID = struct.Struct("!BI")
_WIN = struct.Struct("!BII")
_ACK = struct.Struct("!BQ")

ACK_BYTES = 256 << 10
ACK_DELAY = 0.02
FRAG = 64 << 10
TICK = 0.25


@dataclass(frozen=True)
class PathInfo:
    """A snapshot of one path."""

    method: str
    transport: str
    local: str
    remote: str
    rtt_ms: float | None
    tunnel: bool
    active: bool

    def __str__(self) -> str:
        rtt = f"{self.rtt_ms:.2f} ms" if self.rtt_ms is not None else "?"
        return f"{self.method} ({self.transport}) {self.local} -> {self.remote} rtt {rtt}"


@dataclass
class SpeedResult:
    """One path's speed test: median round trip and goodput.

    ``throughput_mbps`` is what the path is ranked by. When both directions were measured it
    is the slower of ``up_mbps`` (this side sending) and ``down_mbps`` (this side receiving);
    when only this side's sending direction was measured, ``down_mbps`` is None.
    """

    method: str
    latency_ms: float | None
    throughput_mbps: float | None
    bytes: int = 0
    error: str = ""
    up_mbps: float | None = None
    down_mbps: float | None = None

    @property
    def ok(self) -> bool:
        return self.throughput_mbps is not None

    def __str__(self) -> str:
        if not self.ok:
            return f"{self.method:<14} failed: {self.error}"
        lat = f"{self.latency_ms:.2f} ms" if self.latency_ms is not None else "?"
        return f"{self.method:<14} {self.throughput_mbps:9.1f} Mbit/s  latency {lat}"


@dataclass(frozen=True)
class SpeedProgress:
    """One step of a method's speed test, for ``on_progress`` callbacks
    (:meth:`punchy.Link.test_methods`).

    Each tested method yields ``start``, then ``progress`` events (throttled), then exactly
    one ``done``. ``direction`` is ``up`` (this side sending) or ``down`` (the peer sending),
    always seen from the side that receives the event; ``bytes_done`` and ``bytes_total``
    count that direction. ``latency_ms`` is set once the echoes are in, ``up_mbps`` once the
    up direction is measured, and so on. On ``done``, ``throughput_mbps`` is what the method
    is ranked by and ``error`` says why it failed (when it did). ``remote`` is True when the
    peer measured and forwarded the event (on the side that does not control the test).
    """

    method: str
    kind: str
    """``start``, ``progress`` or ``done``."""
    direction: str = "up"
    bytes_done: int = 0
    bytes_total: int = 0
    latency_ms: float | None = None
    up_mbps: float | None = None
    down_mbps: float | None = None
    throughput_mbps: float | None = None
    error: str = ""
    remote: bool = False

    @property
    def ok(self) -> bool:
        """True for a ``done`` event of a method that measured."""
        return self.kind == "done" and self.throughput_mbps is not None


def rank_paths(results: list[tuple[Path, SpeedResult]], margin: float = 0.10) -> list[tuple[Path, SpeedResult]]:
    """Order measured paths fastest first.

    Throughput decides; paths within ``margin`` (10%) of each other are ordered by latency,
    so a much lower round trip wins among near-equal throughputs. Failed tests go last.
    """
    good = [(p, r) for p, r in results if r.ok]
    bad = [(p, r) for p, r in results if not r.ok]
    good.sort(key=lambda x: -(x[1].throughput_mbps or 0.0))
    out: list[tuple[Path, SpeedResult]] = []
    while good:
        top = good[0][1].throughput_mbps or 0.0
        band = [x for x in good if (x[1].throughput_mbps or 0.0) >= top * (1 - margin)]
        band.sort(key=lambda x: x[1].latency_ms if x[1].latency_ms is not None else 1e9)
        out.append(band[0])
        good.remove(band[0])
    return out + bad


@dataclass(frozen=True)
class LinkStats:
    """Counters for one link."""

    bytes_sent: int
    bytes_received: int
    frames_sent: int
    frames_received: int
    retransmits: int
    replays: int
    path_switches: int
    migrations: int


class Stream:
    """A reliable, ordered byte stream inside a link, opened by either side.

    Use :meth:`write` / :meth:`read`, or ``async for chunk in stream``. :meth:`close` sends
    end-of-stream; the peer's reads then return ``b""``.
    """

    def __init__(self, link: Session, sid: int, credit: int) -> None:
        self.id = sid
        self._link = link
        self._rbuf: deque[bytes] = deque()
        self._rsize = 0
        self._eof = False
        self._reset = False
        self._fin_sent = False
        self._rev = asyncio.Event()
        self._credit = credit
        self._cev = asyncio.Event()
        self._wlock = asyncio.Lock()

    @property
    def at_eof(self) -> bool:
        """True once the peer closed its side and every byte was read."""
        return self._eof and not self._rbuf

    async def write(self, data: bytes | bytearray | memoryview) -> None:
        """Send ``data``. Waits while the peer's window or the link's send buffer is full."""
        link = self._link
        mv = memoryview(data)
        n = len(mv)
        async with self._wlock:
            if self._fin_sent:
                raise StreamReset("stream already closed for writing")
            off = 0
            while off < n:
                self._check()
                if self._credit <= 0:
                    self._cev.clear()
                    await self._cev.wait()
                    continue
                if link._must_wait():
                    await link._drain()
                    continue
                k = min(n - off, self._credit, FRAG)
                link._send_seq(_SID.pack(I_DATA, self.id), mv[off : off + k])
                self._credit -= k
                off += k

    async def read(self, n: int = -1) -> bytes:
        """Up to ``n`` bytes (all buffered bytes if ``n < 0``); ``b""`` at end of stream."""
        while not self._rbuf:
            self._check_read()
            if self._eof:
                return b""
            self._rev.clear()
            await self._rev.wait()
        if n < 0 or n >= self._rsize:
            data = b"".join(self._rbuf) if len(self._rbuf) > 1 else self._rbuf[0]
            self._rbuf.clear()
        else:
            parts: list[bytes] = []
            got = 0
            while got < n:
                head = self._rbuf[0]
                need = n - got
                if len(head) <= need:
                    parts.append(self._rbuf.popleft())
                    got += len(head)
                else:
                    parts.append(head[:need])
                    self._rbuf[0] = head[need:]
                    got = n
            data = b"".join(parts)
        self._rsize -= len(data)
        self._link._consumed(self.id, len(data))
        return data

    async def readexactly(self, n: int) -> bytes:
        """Exactly ``n`` bytes; raises ``asyncio.IncompleteReadError`` on early end."""
        parts: list[bytes] = []
        got = 0
        while got < n:
            chunk = await self.read(n - got)
            if not chunk:
                raise asyncio.IncompleteReadError(b"".join(parts), n)
            parts.append(chunk)
            got += len(chunk)
        return b"".join(parts)

    async def close(self) -> None:
        """Send end-of-stream. Reading stays possible until the peer closes too."""
        async with self._wlock:
            if self._fin_sent or self._reset or self._link.closed:
                return
            self._fin_sent = True
            self._link._send_seq(_SID.pack(I_FIN, self.id), b"")
            self._link._maybe_forget(self)

    def reset(self) -> None:
        """Abort the stream in both directions."""
        if self._reset:
            return
        self._reset = True
        if not self._link.closed:
            self._link._send_seq(_SID.pack(I_RST, self.id), b"")
        self._wake()
        self._link._streams.pop(self.id, None)

    def __aiter__(self) -> AsyncIterator[bytes]:
        return self._iter()

    async def _iter(self) -> AsyncIterator[bytes]:
        while True:
            chunk = await self.read()
            if not chunk:
                return
            yield chunk

    def _check(self) -> None:
        if self._reset:
            raise StreamReset(f"stream {self.id} was reset")
        if self._link.closed:
            raise LinkClosed(self._link.close_reason)

    def _check_read(self) -> None:
        if self._reset:
            raise StreamReset(f"stream {self.id} was reset")
        if self._link.closed and not self._eof:
            raise LinkClosed(self._link.close_reason)

    def _wake(self) -> None:
        self._rev.set()
        self._cev.set()

    def __repr__(self) -> str:
        return f"<Stream {self.id}{' eof' if self._eof else ''}{' reset' if self._reset else ''}>"


class Session(LinkHooks):
    """The data layer of one connection: every path to the peer, the sequenced reliable
    stream above them, and the datagram channel. :class:`punchy.Link` wraps it.

    Returned by :func:`punchy.connect`. Three ways to send:

    * :meth:`send` / :meth:`recv`: reliable, ordered messages (boundaries kept).
    * :meth:`open_stream` / :meth:`accept_stream`: reliable byte streams.
    * :meth:`send_datagram` / :meth:`recv_datagram`: unreliable, unordered datagrams.

    The link keeps every working path, sends on the best one and moves to another when it
    dies or a better one appears, without losing or repeating data.
    """

    def __init__(
        self,
        keys: KeySchedule,
        cfg: Config,
        *,
        peer_identity: bytes | None,
        peer_window: int,
    ) -> None:
        self._loop = asyncio.get_running_loop()
        self._keys = keys
        self._cfg = cfg
        self.log = _log.get("session")
        self.peer_identity = peer_identity
        """The peer's identity public key (32 bytes), or None when it sent none."""
        self.sas = keys.sas
        """Six digits; the peer shows the same digits unless someone is in the middle."""
        self.controlling = keys.controlling
        self._paths: list[Path] = []
        self._rpath: Path | None = None
        self._dpath: Path | None = None
        self._send_seq_no = 0
        self._unacked: deque[tuple[int, bytes]] = deque()
        self._unacked_bytes = 0
        self._last_ack_progress = self._loop.time()
        self._rcv_next = 0
        self._ooo: dict[int, bytes] = {}
        self._rcv_since_ack = 0
        self._ack_handle: asyncio.TimerHandle | None = None
        self._writable = asyncio.Event()
        self._writable.set()
        self._msgs: deque[tuple[bytes, int]] = deque()
        self._msg_event = asyncio.Event()
        self._asm: list[bytes] = []
        self._asm_size = 0
        self._asm_granted = 0
        self._msg_credit = peer_window
        self._msg_cev = asyncio.Event()
        self._msg_lock = asyncio.Lock()
        self._window = cfg.stream_window
        self._peer_window = peer_window
        self._grants: dict[int, int] = {}
        self._streams: dict[int, Stream] = {}
        self._accept_q: deque[Stream] = deque()
        self._accept_event = asyncio.Event()
        self._next_sid = 2 if keys.controlling else 1
        self._dgrams: deque[bytes] = deque(maxlen=cfg.datagram_queue)
        self._dgram_event = asyncio.Event()
        self._ready = asyncio.Event()
        self._closed_event = asyncio.Event()
        self.closed = False
        self.close_reason = ""
        self._cleanups: list[Callable[[], Any]] = []
        self._ticker = self._loop.create_task(self._tick())
        self._frames_sent = 0
        self._frames_received = 0
        self._replays = 0
        self._switches = 0
        self._no_path_since: float | None = None
        self.on_path_change: Callable[[PathInfo | None, PathInfo | None], None] | None = None
        """Called as ``f(old, new)`` when the reliable path changes."""
        self._report: Callable[[], list[MethodResult]] = list
        self._migrations: Callable[[], int] = lambda: 0
        self.on_control: Callable[[dict[str, Any]], None] | None = None
        self._ranked: list[Path] = []
        self._speed_rx: dict[int, list[float]] = {}
        self._speed_wait: dict[int, asyncio.Future[tuple[int, float]]] = {}
        self._speed_rx_wait: dict[int, asyncio.Future[tuple[int, float]]] = {}
        self._speed_rx_cb: dict[int, Callable[[int], None]] = {}
        self._echo_wait: dict[int, asyncio.Future[float]] = {}

    # public API ---------------------------------------------------------------------------

    async def send(self, data: bytes | bytearray | memoryview) -> None:
        """Send one message reliably and in order. Waits while buffers are full."""
        mv = memoryview(data)
        n = len(mv)
        if n > self._cfg.max_message:
            raise ValueError(f"message of {n} bytes is over max_message ({self._cfg.max_message})")
        frag = min(FRAG, self._peer_window // 4)
        async with self._msg_lock:
            off = 0
            while True:
                if self.closed:
                    raise LinkClosed(self.close_reason)
                k = min(frag, n - off)
                if self._msg_credit < k:
                    self._msg_cev.clear()
                    await self._msg_cev.wait()
                    continue
                if self._must_wait():
                    await self._drain()
                    continue
                last = off + k >= n
                self._send_seq(b"\x01" if last else b"\x02", mv[off : off + k])
                self._msg_credit -= k
                off += k
                if last:
                    return

    async def recv(self) -> bytes:
        """The next message. Raises :class:`LinkClosed` once the link is closed and drained."""
        while not self._msgs:
            if self.closed:
                raise LinkClosed(self.close_reason)
            self._msg_event.clear()
            await self._msg_event.wait()
        data, charge = self._msgs.popleft()
        if charge:
            self._consumed(0, charge)
        return data

    def send_datagram(self, data: bytes | bytearray | memoryview) -> None:
        """Send an unreliable datagram (dropped silently when there is no path).

        Raises ``ValueError`` if it is larger than :attr:`max_datagram_size`.
        """
        if self.closed:
            raise LinkClosed(self.close_reason)
        p = self._dpath
        if p is None:
            return
        b = bytes(data)
        if len(b) > p.max_datagram:
            raise ValueError(f"datagram of {len(b)} bytes is over {p.max_datagram}")
        p.send_datagram(b)

    async def recv_datagram(self) -> bytes:
        """The next datagram."""
        while not self._dgrams:
            if self.closed:
                raise LinkClosed(self.close_reason)
            self._dgram_event.clear()
            await self._dgram_event.wait()
        return self._dgrams.popleft()

    async def open_stream(self) -> Stream:
        """Open a new stream. The peer gets it from :meth:`accept_stream`."""
        if self.closed:
            raise LinkClosed(self.close_reason)
        sid = self._next_sid
        self._next_sid += 2
        s = Stream(self, sid, self._peer_window)
        self._streams[sid] = s
        self._send_seq(_SID.pack(I_OPEN, sid), b"")
        return s

    async def accept_stream(self) -> Stream:
        """The next stream the peer opened."""
        while not self._accept_q:
            if self.closed:
                raise LinkClosed(self.close_reason)
            self._accept_event.clear()
            await self._accept_event.wait()
        return self._accept_q.popleft()

    async def close(self, timeout: float = 2.0) -> None:
        """Flush unacknowledged data (up to ``timeout`` seconds), tell the peer, close."""
        if self.closed:
            await self._run_cleanups()
            return
        end = self._loop.time() + timeout
        while self._unacked and self._rpath is not None and self._loop.time() < end:
            self._writable.clear()
            try:
                await asyncio.wait_for(self._writable.wait(), max(0.0, end - self._loop.time()))
            except asyncio.TimeoutError:
                break
        for p in list(self._paths):
            if not p.dead:
                try:
                    p.send_frame(bytes([S_CLOSE]) + b"bye")
                except Exception:
                    pass
        await asyncio.sleep(0)
        self._shutdown("closed")
        await self._run_cleanups()

    async def wait_closed(self) -> None:
        """Wait until the link is closed (by either side or by losing every path)."""
        await self._closed_event.wait()

    async def __aenter__(self) -> Session:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.close()

    @property
    def path(self) -> PathInfo | None:
        """The path reliable data uses now."""
        return self._info(self._rpath) if self._rpath else None

    @property
    def paths(self) -> list[PathInfo]:
        """Every live path, active one first."""
        ps = sorted((p for p in self._paths if not p.dead), key=lambda p: p is not self._rpath)
        return [self._info(p) for p in ps]

    @property
    def rtt(self) -> float | None:
        """Round-trip time of the active path in seconds."""
        return self._rpath.rtt if self._rpath else None

    @property
    def max_datagram_size(self) -> int:
        """Largest datagram :meth:`send_datagram` accepts on the current path."""
        return self._dpath.max_datagram if self._dpath else 0

    @property
    def report(self) -> list[MethodResult]:
        """What every method did while connecting (updated as late paths arrive)."""
        return self._report()

    @property
    def stats(self) -> LinkStats:
        sent = recv = retx = 0
        for p in self._paths:
            sent += p.bytes_sent
            recv += p.bytes_received
            retx += getattr(p, "retransmits", 0)
        return LinkStats(
            sent,
            recv,
            self._frames_sent,
            self._frames_received,
            retx,
            self._replays,
            self._switches,
            self._migrations(),
        )

    def __repr__(self) -> str:
        return f"<Session {self.path or 'no path'}{' closed' if self.closed else ''}>"

    def path_objects(self) -> list[Path]:
        """The live :class:`~punchy.paths.Path` objects (for :meth:`speed_test` and :meth:`use_path`)."""
        return [p for p in self._paths if not p.dead]

    def use_path(self, path: Path | str) -> None:
        """Move reliable traffic to ``path`` (or the best live path of a method name) now.

        Data in flight is not lost: the receiver orders by sequence number across paths.
        """
        if isinstance(path, str):
            cands = [p for p in self._paths if not p.dead and p.method == path]
            if not cands:
                raise ValueError(f"no live path for method {path!r}")
            path = min(cands, key=self._rtt)
        self._ranked = [path] + [p for p in self._ranked if p is not path]
        self._select()

    migrate = use_path

    def set_ranking(self, paths: list[Path]) -> None:
        """Prefer ``paths`` in this order (the first live one carries reliable data)."""
        self._ranked = list(paths)
        self._select()

    async def send_control(self, msg: dict[str, Any]) -> None:
        """Send a negotiation message to the peer's :attr:`on_control` (reliable, ordered)."""
        if self.closed:
            raise LinkClosed(self.close_reason)
        self._send_seq(bytes([I_CTRL]), json.dumps(msg, separators=(",", ":")).encode())

    async def ping(self, path: Path | None = None, timeout: float = 2.0) -> float:
        """One round trip on ``path`` (default: the active one), in seconds."""
        p = path or self._rpath
        if p is None:
            raise LinkClosed("no path")
        tid = int.from_bytes(os.urandom(4), "big")
        fut: asyncio.Future[float] = self._loop.create_future()
        self._echo_wait[tid] = fut
        from .paths import clock

        p.send_frame(struct.pack("!BId", S_ECHO, tid, clock()))
        try:
            return await asyncio.wait_for(fut, timeout)
        finally:
            self._echo_wait.pop(tid, None)

    async def speed_test(
        self,
        path: Path,
        nbytes: int | None = None,
        pings: int = 5,
        timeout: float = 15.0,
        progress: Callable[[SpeedProgress], None] | None = None,
    ) -> SpeedResult:
        """Measure ``path``: median round trip of ``pings`` echoes, then goodput of ``nbytes``
        sent by this side (one direction; see :meth:`speed_pull` for the other).

        The peer's link answers on its own; it does not need to call anything. ``progress``
        gets a ``progress`` :class:`SpeedProgress` once the echoes are in and then for every
        chunk sent (unthrottled: throttle in the callback).
        """
        n = nbytes if nbytes is not None else self._cfg.speed_bytes
        res = SpeedResult(path.method, None, None)
        try:
            rtts = []
            for _ in range(pings):
                try:
                    rtts.append(await self.ping(path, 2.0))
                except asyncio.TimeoutError:
                    continue
            if not rtts:
                res.error = "no echo answer"
                return res
            res.latency_ms = statistics.median(rtts) * 1000
            on_sent: Callable[[int], None] | None = None
            if progress is not None:
                lat = res.latency_ms
                prog = progress

                def on_sent(sent: int) -> None:
                    prog(SpeedProgress(path.method, "progress", "up", sent, n, latency_ms=lat))

                on_sent(0)
            got, span = await self.speed_push(path, n, timeout=timeout, progress=on_sent)
            res.bytes = got
            res.throughput_mbps = res.up_mbps = got * 8 / max(span, 1e-4) / 1e6
        except (asyncio.TimeoutError, OSError, LinkClosed) as e:
            res.error = str(e) or type(e).__name__
        return res

    async def speed_push(
        self,
        path: Path,
        nbytes: int,
        tid: int | None = None,
        timeout: float = 15.0,
        progress: Callable[[int], None] | None = None,
    ) -> tuple[int, float]:
        """Send ``nbytes`` of test data on ``path``. Returns the bytes the peer received and
        the seconds between its first and last test frame (its receive span). ``progress``
        gets the bytes sent so far after each chunk."""
        if tid is None:
            tid = int.from_bytes(os.urandom(4), "big")
        fut: asyncio.Future[tuple[int, float]] = self._loop.create_future()
        self._speed_wait[tid] = fut
        try:
            chunk = os.urandom(32 * 1024)
            head = struct.pack("!BIB", S_SPEED, tid, 0)
            sent = 0
            end = self._loop.time() + timeout
            while sent < nbytes:
                if path.dead or self.closed:
                    raise OSError("the path died during the test")
                if not path.writable():
                    if self._loop.time() > end:
                        raise asyncio.TimeoutError()
                    await asyncio.sleep(0.001)
                    continue
                path.send_frame(head + chunk)
                sent += len(chunk)
                if progress is not None:
                    progress(min(sent, nbytes))
                if sent % (512 * 1024) == 0:
                    await asyncio.sleep(0)
            path.send_frame(struct.pack("!BIB", S_SPEED, tid, 1))
            return await asyncio.wait_for(fut, max(1.0, end - self._loop.time()))
        finally:
            self._speed_wait.pop(tid, None)

    async def speed_pull(
        self,
        ask: Callable[[int], Awaitable[None]],
        timeout: float = 15.0,
        progress: Callable[[int], None] | None = None,
    ) -> tuple[int, float]:
        """Measure the peer's sending direction: ``ask(tid)`` must make the peer call
        :meth:`speed_push` with that ``tid``. Returns the bytes this side received and its
        receive span in seconds. ``progress`` gets the bytes received so far, per frame."""
        tid = int.from_bytes(os.urandom(4), "big")
        fut: asyncio.Future[tuple[int, float]] = self._loop.create_future()
        self._speed_rx_wait[tid] = fut
        if progress is not None:
            self._speed_rx_cb[tid] = progress
        try:
            await ask(tid)
            return await asyncio.wait_for(fut, timeout)
        finally:
            self._speed_rx_wait.pop(tid, None)
            self._speed_rx.pop(tid, None)
            self._speed_rx_cb.pop(tid, None)

    def _speed_pull_failed(self, tid: int, why: str) -> None:
        fut = self._speed_rx_wait.get(tid)
        if fut is not None and not fut.done():
            fut.set_exception(OSError(why))

    # paths --------------------------------------------------------------------------------

    def _info(self, p: Path) -> PathInfo:
        return PathInfo(
            method=p.method,
            transport=p.kind,
            local=p.local_text(),
            remote=p.remote_text(),
            rtt_ms=p.rtt * 1000 if p.rtt is not None else None,
            tunnel=p.is_tunnel,
            active=p is self._rpath,
        )

    def add_path(self, path: Path) -> None:
        """A newly verified path (called by the connect machinery and the extras)."""
        if self.closed or path.dead or path in self._paths:
            return
        self._paths.append(path)
        self._no_path_since = None
        self._select()
        if not self._ready.is_set():
            self._ready.set()

    def _path_dead(self, path: Path) -> None:
        if path in self._paths:
            self._paths.remove(path)
        if self.closed:
            return
        self.log.debug("path down: %s %s", path.method, path.remote_text())
        if path is self._rpath or path is self._dpath:
            self._select(force=True)
        if not any(not p.dead for p in self._paths) and self._no_path_since is None:
            self._no_path_since = self._loop.time()

    def _rtt(self, p: Path) -> float:
        r = p.min_rtt if p.min_rtt is not None else p.rtt
        return r if r is not None else 0.5

    def _ideal(self, alive: list[Path]) -> Path:
        for p in self._ranked:
            if p in alive:
                return p
        direct = [p for p in alive if not p.is_tunnel] or alive
        reliable = direct
        streams = [p for p in reliable if p.kind != "udp"]
        udp = [p for p in reliable if p.kind == "udp"]
        best_s = min(streams, key=self._rtt) if streams else None
        best_u = min(udp, key=self._rtt) if udp else None
        pref = self._cfg.prefer
        if pref == "rtt" or best_s is None or best_u is None:
            return min(reliable, key=self._rtt)
        if pref == "tcp":
            return best_s
        if pref == "udp":
            return best_u
        # auto: kernel-reliable streams win unless clearly slower; hysteresis keeps the choice
        slack = 2.0 if self._rpath is best_s else 1.5
        if self._rtt(best_s) <= self._rtt(best_u) * slack + 0.002:
            return best_s
        return best_u

    def _select(self, force: bool = False) -> None:
        alive = [p for p in self._paths if not p.dead]
        old = self._rpath
        if not alive:
            self._rpath = self._dpath = None
            if old is not None:
                self.log.info("every path is down (last was %s)", old.method)
                self._notify(old, None)
            return
        ideal = self._ideal(alive)
        cur = self._rpath
        switch = (
            cur is None
            or cur.dead
            or cur not in alive
            or (cur.is_tunnel and not ideal.is_tunnel)
            or (bool(self._ranked) and ideal is self._ranked[0])
            or (ideal is not cur and (ideal.kind != cur.kind or self._rtt(ideal) < 0.9 * self._rtt(cur)))
        )
        if switch and ideal is not cur:
            self.log.info(
                "reliable traffic: %s -> %s (%s)",
                cur.method if cur is not None else "none",
                ideal.method,
                ideal.remote_text(),
            )
            self._rpath = ideal
            self._switches += 1 if cur is not None else 0
            if cur is None or cur.dead or force:
                self._replay(ideal)
            self._notify(cur, ideal)
            self._wake_writers()
        direct_udp = [p for p in alive if p.kind == "udp" and not p.is_tunnel]
        best_d = min(direct_udp, key=self._rtt) if direct_udp else self._rpath
        d = self._dpath
        if (
            d is None
            or d.dead
            or d not in alive
            or (best_d is not None and best_d is not d and (d.kind != "udp" or self._rtt(best_d) < 0.9 * self._rtt(d)))
        ):
            self._dpath = best_d

    def _notify(self, old: Path | None, new: Path | None) -> None:
        cb = self.on_path_change
        if cb is not None:
            try:
                cb(self._info(old) if old else None, self._info(new) if new else None)
            except Exception:
                pass

    def _replay(self, path: Path) -> None:
        if not self._unacked:
            return
        self._replays += 1
        for _, frame in self._unacked:
            path.send_frame(frame)

    # sending ------------------------------------------------------------------------------

    def _must_wait(self) -> bool:
        p = self._rpath
        return p is None or self._unacked_bytes >= self._cfg.send_buffer or not p.writable()

    async def _drain(self) -> None:
        while True:
            if self.closed:
                raise LinkClosed(self.close_reason)
            if not self._must_wait():
                return
            self._writable.clear()
            await self._writable.wait()

    def _wake_writers(self) -> None:
        self._writable.set()

    def _send_seq(self, head: bytes, payload: bytes | memoryview) -> None:
        seq = self._send_seq_no
        self._send_seq_no = seq + 1
        frame = b"".join((_SEQ_HEAD.pack(S_DATA, seq), head, payload))
        self._unacked.append((seq, frame))
        self._unacked_bytes += len(frame)
        self._frames_sent += 1
        p = self._rpath
        if p is not None:
            p.send_frame(frame)

    def _consumed(self, sid: int, n: int) -> None:
        if self.closed or n <= 0:
            return
        g = self._grants.get(sid, 0) + n
        if g >= self._window // 4:
            self._grants[sid] = 0
            self._send_seq(_WIN.pack(I_WIN, sid, g), b"")
        else:
            self._grants[sid] = g

    def _maybe_forget(self, s: Stream) -> None:
        if s._fin_sent and s._eof:
            self._streams.pop(s.id, None)

    # receiving ----------------------------------------------------------------------------

    def _on_frame(self, path: Path, frame: bytes) -> None:
        if self.closed or not frame:
            return
        t = frame[0]
        if t == S_DATA:
            if len(frame) < 10:
                return
            seq = int.from_bytes(frame[1:9], "big")
            self._frames_received += 1
            if seq == self._rcv_next:
                self._rcv_next = seq + 1
                self._dispatch(frame)
                ooo = self._ooo
                if ooo:
                    nxt = self._rcv_next
                    while nxt in ooo:
                        self._dispatch(ooo.pop(nxt))
                        nxt += 1
                    self._rcv_next = nxt
            elif seq > self._rcv_next:
                self._ooo.setdefault(seq, frame)
            self._rcv_since_ack += len(frame)
            if self._rcv_since_ack >= ACK_BYTES:
                self._send_ack(path)
            elif self._ack_handle is None:
                self._ack_handle = self._loop.call_later(ACK_DELAY, self._ack_due)
        elif t == S_ACK:
            if len(frame) >= 9:
                self._on_ack(int.from_bytes(frame[1:9], "big"))
        elif t == S_CLOSE:
            self._shutdown("closed by peer")
            self._loop.create_task(self._run_cleanups())
        elif t == S_SPEED:
            self._on_speed(path, frame)
        elif t == S_SPEED_R and len(frame) >= 21:
            tid, got, span_us = struct.unpack_from("!IQQ", frame, 1)
            fut = self._speed_wait.pop(tid, None)
            if fut is not None and not fut.done():
                fut.set_result((got, span_us / 1e6))
        elif t == S_ECHO:
            path.send_frame(bytes([S_ECHO_R]) + frame[1:])
        elif t == S_ECHO_R and len(frame) >= 13:
            tid, ts = struct.unpack_from("!Id", frame, 1)
            efut = self._echo_wait.pop(tid, None)
            if efut is not None and not efut.done():
                from .paths import clock

                r = clock() - ts
                path._rtt_sample(r)
                efut.set_result(r)

    def _on_speed(self, path: Path, frame: bytes) -> None:
        if len(frame) < 6:
            return
        tid, fin = struct.unpack_from("!IB", frame, 1)
        from .paths import clock

        now = clock()
        st = self._speed_rx.get(tid)
        if st is None:
            st = self._speed_rx[tid] = [0.0, now, now]
        if fin:
            self._speed_rx.pop(tid, None)
            path.send_frame(struct.pack("!BIQQ", S_SPEED_R, tid, int(st[0]), int((now - st[1]) * 1e6)))
            fut = self._speed_rx_wait.get(tid)
            if fut is not None and not fut.done():
                fut.set_result((int(st[0]), now - st[1]))
            return
        st[0] += len(frame) - 6
        st[2] = now
        cb = self._speed_rx_cb.get(tid)
        if cb is not None:
            cb(int(st[0]))

    def _ack_due(self) -> None:
        self._ack_handle = None
        if self._rcv_since_ack:
            self._send_ack(None)

    def _send_ack(self, via: Path | None) -> None:
        if self._ack_handle is not None:
            self._ack_handle.cancel()
            self._ack_handle = None
        self._rcv_since_ack = 0
        p = self._rpath or via
        if p is None or p.dead:
            p = next((x for x in self._paths if not x.dead), None)
        if p is not None:
            p.send_frame(_ACK.pack(S_ACK, self._rcv_next))

    def _on_ack(self, nxt: int) -> None:
        q = self._unacked
        freed = False
        while q and q[0][0] < nxt:
            self._unacked_bytes -= len(q.popleft()[1])
            freed = True
        if freed:
            self._last_ack_progress = self._loop.time()
            self._writable.set()

    def _dispatch(self, frame: bytes) -> None:
        t = frame[9]
        if t in (I_MSG, I_MSG_MORE):
            part = frame[10:]
            n = len(part)
            if t == I_MSG and not self._asm:
                self._msgs.append((part, n))
            else:
                self._asm.append(part)
                self._asm_size += n
                if self._asm_size > self._window // 2:
                    # a message larger than the window: grant as it arrives, or it never completes
                    self._asm_granted += n
                    self._consumed(0, n)
                if t == I_MSG:
                    data = b"".join(self._asm)
                    self._msgs.append((data, self._asm_size - self._asm_granted))
                    self._asm.clear()
                    self._asm_size = self._asm_granted = 0
            self._msg_event.set()
            return
        if t == I_CTRL:
            cb = self.on_control
            if cb is not None:
                try:
                    msg = json.loads(frame[10:])
                except ValueError:
                    return
                if isinstance(msg, dict):
                    cb(msg)
            return
        if len(frame) < 14:
            return
        sid = int.from_bytes(frame[10:14], "big")
        if t == I_DATA:
            s = self._streams.get(sid)
            if s is not None and not s._reset:
                chunk = frame[14:]
                s._rbuf.append(chunk)
                s._rsize += len(chunk)
                s._rev.set()
        elif t == I_WIN:
            if len(frame) >= 18:
                inc = int.from_bytes(frame[14:18], "big")
                if sid == 0:
                    self._msg_credit += inc
                    self._msg_cev.set()
                else:
                    st = self._streams.get(sid)
                    if st is not None:
                        st._credit += inc
                        st._cev.set()
        elif t == I_OPEN:
            if sid not in self._streams and (sid & 1) == (0 if not self.controlling else 1):
                st = Stream(self, sid, self._peer_window)
                self._streams[sid] = st
                self._accept_q.append(st)
                self._accept_event.set()
        elif t == I_FIN:
            st = self._streams.get(sid)
            if st is not None:
                st._eof = True
                st._rev.set()
                self._maybe_forget(st)
        elif t == I_RST:
            st = self._streams.pop(sid, None)
            if st is not None:
                st._reset = True
                st._wake()

    def _on_datagram(self, path: Path, data: bytes) -> None:
        if not self.closed:
            self._dgrams.append(data)
            self._dgram_event.set()

    # housekeeping -------------------------------------------------------------------------

    async def _tick(self) -> None:
        cfg = self._cfg
        try:
            while not self.closed:
                await asyncio.sleep(TICK)
                now = self._loop.time()
                for p in list(self._paths):
                    if p.dead:
                        continue
                    if now - p.last_rx > cfg.idle_timeout:
                        self.log.debug("path %s idle for %.1f s: closing it", p.method, now - p.last_rx)
                        p.close("idle")
                        continue
                    if now - p.last_ping >= cfg.keepalive:
                        p.last_ping = now
                        p.ping()
                # fast failover: the active path stopped acknowledging, an alternate exists
                rp = self._rpath
                if rp is not None and self._unacked:
                    stall = max(1.0, 8 * self._rtt(rp))
                    if now - self._last_ack_progress > stall and now - rp.last_rx > stall:
                        others = [p for p in self._paths if not p.dead and p is not rp]
                        if others:
                            self._rpath = self._ideal(others)
                            self.log.info(
                                "%s stalled (no ack for %.2f s): failing over to %s",
                                rp.method,
                                now - self._last_ack_progress,
                                self._rpath.method,
                            )
                            self._switches += 1
                            self._replay(self._rpath)
                            self._last_ack_progress = now
                            self._notify(rp, self._rpath)
                            self._wake_writers()
                else:
                    self._last_ack_progress = now
                self._select()
                if self._no_path_since is not None and now - self._no_path_since > cfg.recover_time:
                    self.log.info("no path came back within %g s: closing", cfg.recover_time)
                    self._shutdown("every path to the peer died")
                    await self._run_cleanups()
                    return
        except asyncio.CancelledError:
            pass

    def _shutdown(self, reason: str) -> None:
        if self.closed:
            return
        self.closed = True
        self.close_reason = reason
        if self._ack_handle is not None:
            self._ack_handle.cancel()
        if not self._ticker.done() and self._ticker is not asyncio.current_task():
            self._ticker.cancel()
        for p in list(self._paths):
            if not p.dead:
                p.close(reason)
        self._paths.clear()
        self._rpath = self._dpath = None
        for ev in (
            self._writable,
            self._msg_event,
            self._msg_cev,
            self._dgram_event,
            self._accept_event,
            self._ready,
            self._closed_event,
        ):
            ev.set()
        for s in list(self._streams.values()):
            s._wake()

    async def _run_cleanups(self) -> None:
        fns, self._cleanups = self._cleanups, []
        for fn in fns:
            try:
                r = fn()
                if asyncio.iscoroutine(r):
                    await asyncio.wait_for(r, 3.0)
            except Exception:
                pass
