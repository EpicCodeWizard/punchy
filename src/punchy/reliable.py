"""Reliable, ordered byte delivery over one UDP path.

A small TCP-like ARQ: the byte stream is cut into numbered segments; the receiver answers with
a cumulative ack plus up to 16 SACK ranges; loss is found RACK-style (a later segment arrived
first) or by the retransmission timer. Congestion control is NewReno (``reno``), a compact
CUBIC (``cubic``) or a constant window (``fixed``, for LANs the user trusts).
"""

from __future__ import annotations

import asyncio
import struct
import time
from collections import deque
from collections.abc import Callable
from typing import Any

K_DATA = 3
K_ACK = 4

_ACK_HEAD = struct.Struct("!BQIB")
_RANGE = struct.Struct("!QI")
_SEQ = struct.Struct("!BQ")

ACK_EVERY = 16
MAX_RANGES = 16
MAX_OOO = 1 << 16
MAX_CWND = 64 << 20
_clock = time.perf_counter
LOW_WATER = 256 << 10
CUBIC_C = 0.4
CUBIC_BETA = 0.7


class Reliable:
    """One direction's sender and the other direction's receiver for a path."""

    def __init__(
        self,
        loop: asyncio.AbstractEventLoop,
        send_plain: Callable[[bytes], None],
        deliver: Callable[[bytes], None],
        *,
        mss: int,
        cc: str = "reno",
        fixed_window: int = 512,
        initial_rtt: float | None = None,
        min_rto: float = 0.05,
        max_rto: float = 2.0,
        max_rto_count: int = 8,
        on_dead: Callable[[], None] | None = None,
        on_drain: Callable[[], None] | None = None,
    ) -> None:
        self._loop = loop
        self._send_plain = send_plain
        self._deliver = deliver
        self.mss = mss
        self._cc = cc
        self._min_rto = min_rto
        self._max_rto = max_rto
        self._max_rto_count = max_rto_count
        self._on_dead = on_dead
        self._on_drain = on_drain
        self.closed = False
        # sender
        self._buf = bytearray()
        self._off = 0
        self._inflight: dict[int, list[Any]] = {}  # seq -> [data, sent_at, retransmitted, lost]
        self._lost: deque[int] = deque()
        self._next_seq = 0
        self._in_flight_bytes = 0
        self._largest_acked = -1
        self._rack_time = 0.0
        self._recovery_end = -1
        if cc == "fixed":
            self.cwnd = float(fixed_window * mss)
        else:
            self.cwnd = float(32 * mss)
        self.ssthresh = float("inf")
        self._w_max = 0.0
        self._epoch = 0.0
        self._k = 0.0
        self.srtt: float | None = initial_rtt
        self.rttvar = (initial_rtt / 2) if initial_rtt else 0.05
        self.min_rtt = initial_rtt or 1.0
        self.rto = self._clamp((initial_rtt or 0.1) * 3)
        self._backoff = 0
        self._rto_count = 0
        self._deadline = 0.0
        self._timer: asyncio.TimerHandle | None = None
        # receiver
        self._rcv_next = 0
        self._ooo: dict[int, bytes] = {}
        self._ack_pending = 0
        self._first_unacked = 0.0
        self._ack_timer: asyncio.Handle | None = None
        self._pump_handle: asyncio.Handle | None = None
        # stats
        self.sent_segments = 0
        self.retransmits = 0

    def _clamp(self, rto: float) -> float:
        return min(self._max_rto, max(self._min_rto, rto))

    def set_mss(self, mss: int) -> None:
        """A larger packet size was found for the path: scale the window with it."""
        if mss <= self.mss:
            return
        ratio = mss / self.mss
        self.mss = mss
        if self._cc == "fixed":
            self.cwnd *= ratio
        else:
            self.cwnd = max(self.cwnd * ratio, 32.0 * mss)
            if self.ssthresh != float("inf"):
                self.ssthresh *= ratio
        self._pump()

    # sender -------------------------------------------------------------------------------

    def write(self, data: bytes | bytearray | memoryview) -> None:
        """Queue bytes for reliable delivery.

        Less than a packet's worth waits for the end of the current loop iteration, so many
        small writes share packets (one encryption and one send instead of many)."""
        if self.closed:
            return
        self._buf += data
        if len(self._buf) - self._off >= self.mss:
            self._pump()
        elif self._pump_handle is None:
            self._pump_handle = self._loop.call_soon(self._deferred_pump)

    def _deferred_pump(self) -> None:
        self._pump_handle = None
        self._pump()

    @property
    def unsent(self) -> int:
        """Bytes written but not yet sent once."""
        return len(self._buf) - self._off

    @property
    def outstanding(self) -> int:
        """Bytes not yet acknowledged (unsent plus in flight plus lost)."""
        return self.unsent + sum(len(s[0]) for s in self._inflight.values())

    def _pump(self) -> None:
        if self.closed:
            return
        now = _clock()
        send = self._send_plain
        inflight = self._inflight
        mss = self.mss
        sent = False
        while self._in_flight_bytes < self.cwnd:
            if self._lost:
                seq = self._lost.popleft()
                seg = inflight.get(seq)
                if seg is None or not seg[3]:
                    continue
                seg[1] = now
                seg[2] = True
                seg[3] = False
                self._in_flight_bytes += len(seg[0])
                self.retransmits += 1
                send(_SEQ.pack(K_DATA, seq) + seg[0])
                sent = True
                continue
            off = self._off
            if off >= len(self._buf):
                break
            chunk = self._buf[off : off + mss]
            self._off = off + len(chunk)
            seq = self._next_seq
            self._next_seq = seq + 1
            inflight[seq] = [chunk, now, False, False]
            self._in_flight_bytes += len(chunk)
            self.sent_segments += 1
            send(_SEQ.pack(K_DATA, seq) + chunk)
            sent = True
        if self._off > 262144 and self._off * 2 > len(self._buf):
            del self._buf[: self._off]
            self._off = 0
        if sent:
            if not self._deadline or self._timer is None:
                self._arm()

    def _arm(self) -> None:
        self._deadline = self._loop.time() + self.rto * (1 << self._backoff)
        if self._timer is None:
            self._timer = self._loop.call_at(self._deadline, self._on_timer)

    def _on_timer(self) -> None:
        self._timer = None
        if self.closed or not self._inflight:
            self._deadline = 0.0
            return
        now = self._loop.time()
        if now < self._deadline - 0.0005:
            self._timer = self._loop.call_at(self._deadline, self._on_timer)
            return
        self._rto_count += 1
        if self._rto_count > self._max_rto_count:
            if self._on_dead is not None:
                self._on_dead()
            return
        for seq, seg in self._inflight.items():
            if not seg[3]:
                seg[3] = True
                self._in_flight_bytes -= len(seg[0])
                self._lost.append(seq)
        if self._cc != "fixed":
            self.ssthresh = max(self.cwnd / 2, 2.0 * self.mss)
            self.cwnd = 2.0 * self.mss
            self._recovery_end = self._next_seq
        self._backoff = min(self._backoff + 1, 6)
        self._deadline = 0.0
        self._pump()
        if self._timer is None and self._inflight:
            self._arm()

    def on_ack(self, body: bytes) -> None:
        """Handle an ACK packet (``body`` starts with the kind byte)."""
        if self.closed or len(body) < _ACK_HEAD.size:
            return
        _, cum, delay_us, n = _ACK_HEAD.unpack_from(body, 0)
        now = _clock()
        inflight = self._inflight
        newly = 0
        sample_seq = -1
        sample_sent = 0.0
        rack = self._rack_time
        # cumulative part
        while inflight:
            seq = next(iter(inflight))
            if seq >= cum:
                break
            seg = inflight.pop(seq)
            ln = len(seg[0])
            if not seg[3]:
                self._in_flight_bytes -= ln
            newly += ln
            if seg[1] > rack:
                rack = seg[1]
            if not seg[2] and seq > sample_seq:
                sample_seq, sample_sent = seq, seg[1]
        largest = cum - 1
        # selective part
        pos = _ACK_HEAD.size
        for _ in range(min(n, MAX_RANGES)):
            if pos + _RANGE.size > len(body):
                break
            start, count = _RANGE.unpack_from(body, pos)
            pos += _RANGE.size
            end = start + count
            if end - 1 > largest:
                largest = end - 1
            for seq in range(max(start, cum), end):
                if seq not in inflight:
                    continue
                seg = inflight.pop(seq)
                ln = len(seg[0])
                if not seg[3]:
                    self._in_flight_bytes -= ln
                newly += ln
                if seg[1] > rack:
                    rack = seg[1]
                if not seg[2] and seq > sample_seq:
                    sample_seq, sample_sent = seq, seg[1]
        self._rack_time = rack
        if largest > self._largest_acked:
            self._largest_acked = largest
        if sample_seq >= 0:
            r = now - sample_sent - delay_us / 1e6
            if r <= 0:
                r = now - sample_sent
            self._rtt_sample(r)
        if newly:
            self._rto_count = 0
            self._backoff = 0
        # loss detection: a segment sent before one that was delivered, by a reorder margin or
        # by three segments, is lost
        if inflight:
            reo = max(self.min_rtt / 4, 0.0005)
            thr_seq = self._largest_acked - 3
            first_lost = -1
            for seq, seg in inflight.items():
                if seq >= self._largest_acked:
                    break
                if seg[3]:
                    continue
                sent_at = seg[1]
                if sent_at <= rack - reo or (seq <= thr_seq and sent_at <= rack):
                    seg[3] = True
                    self._in_flight_bytes -= len(seg[0])
                    self._lost.append(seq)
                    if first_lost < 0:
                        first_lost = seq
            if first_lost >= 0:
                self._congestion(first_lost, now)
        if newly:
            self._grow(newly, now)
        if inflight:
            self._deadline = self._loop.time() + self.rto
            if self._timer is None:
                self._timer = self._loop.call_at(self._deadline, self._on_timer)
        else:
            self._deadline = 0.0
        self._pump()
        if self._on_drain is not None and self.unsent < LOW_WATER:
            self._on_drain()

    def _rtt_sample(self, r: float) -> None:
        if r < self.min_rtt:
            self.min_rtt = r
        if self.srtt is None:
            self.srtt = r
            self.rttvar = r / 2
        else:
            self.rttvar = 0.75 * self.rttvar + 0.25 * abs(self.srtt - r)
            self.srtt = 0.875 * self.srtt + 0.125 * r
        self.rto = self._clamp(self.srtt + max(4 * self.rttvar, 0.002))

    def _congestion(self, seq: int, now: float) -> None:
        if self._cc == "fixed" or seq < self._recovery_end:
            return
        self._recovery_end = self._next_seq
        if self._cc == "cubic":
            segs = self.cwnd / self.mss
            self._w_max = segs
            self.cwnd = max(segs * CUBIC_BETA, 2.0) * self.mss
            self._k = (self._w_max * (1 - CUBIC_BETA) / CUBIC_C) ** (1 / 3)
            self._epoch = now
        else:
            self.cwnd = max(self.cwnd / 2, 2.0 * self.mss)
        self.ssthresh = self.cwnd

    def _grow(self, acked: int, now: float) -> None:
        if self._cc == "fixed" or self._largest_acked < self._recovery_end:
            return
        if self.cwnd < self.ssthresh:
            self.cwnd += acked
        elif self._cc == "cubic":
            t = now - self._epoch + (self.srtt or 0.0)
            target = CUBIC_C * (t - self._k) ** 3 + self._w_max
            segs = self.cwnd / self.mss
            # the Reno-friendly floor keeps CUBIC from being slower than Reno on short paths
            reno = segs + acked / self.cwnd
            if target > segs:
                segs += (target - segs) * acked / self.cwnd
            self.cwnd = max(segs, reno) * self.mss
        else:
            self.cwnd += self.mss * acked / self.cwnd
        if self.cwnd > MAX_CWND:
            self.cwnd = float(MAX_CWND)

    # receiver -----------------------------------------------------------------------------

    def on_data(self, body: bytes) -> None:
        """Handle a DATA packet (``body`` starts with the kind byte)."""
        if self.closed or len(body) < 9:
            return
        seq = int.from_bytes(body[1:9], "big")
        immediate = False
        if seq == self._rcv_next:
            self._rcv_next = seq + 1
            payload = body[9:]
            if len(payload) < self.mss:
                immediate = True
            self._deliver(payload)
            ooo = self._ooo
            if ooo:
                immediate = True
                nxt = self._rcv_next
                while nxt in ooo:
                    self._deliver(ooo.pop(nxt))
                    nxt += 1
                self._rcv_next = nxt
        elif seq > self._rcv_next:
            if seq not in self._ooo and len(self._ooo) < MAX_OOO:
                self._ooo[seq] = body[9:]
            # tell the sender about a new gap at once, then every 4th packet beyond it
            immediate = len(self._ooo) == 1 or len(self._ooo) % 4 == 0
        else:
            immediate = True
        if self.closed:
            return
        self._ack_pending += 1
        if self._ack_pending == 1:
            self._first_unacked = _clock()
        if immediate or self._ack_pending >= ACK_EVERY:
            self.send_ack()
        elif self._ack_timer is None:
            # ack once the current receive batch is done (call_soon runs after it): cheaper than
            # an ack per packet, and no timer (event-loop timers round up to 15.6 ms on Windows)
            self._ack_timer = self._loop.call_soon(self._ack_due)

    def _ack_due(self) -> None:
        self._ack_timer = None
        if self._ack_pending:
            self.send_ack()

    def send_ack(self) -> None:
        if self.closed:
            return
        if self._ack_timer is not None:
            self._ack_timer.cancel()
            self._ack_timer = None
        delay = int(max(0.0, _clock() - self._first_unacked) * 1e6) if self._ack_pending else 0
        self._ack_pending = 0
        ranges: list[tuple[int, int]] = []
        if self._ooo:
            keys = sorted(self._ooo)
            start = prev = keys[0]
            for k in keys[1:]:
                if k == prev + 1:
                    prev = k
                    continue
                ranges.append((start, prev + 1 - start))
                if len(ranges) >= MAX_RANGES:
                    break
                start = prev = k
            if len(ranges) < MAX_RANGES:
                ranges.append((start, prev + 1 - start))
        parts = [_ACK_HEAD.pack(K_ACK, self._rcv_next, min(delay, 0xFFFFFFFF), len(ranges))]
        parts.extend(_RANGE.pack(s, c) for s, c in ranges)
        self._send_plain(b"".join(parts))

    def close(self) -> None:
        self.closed = True
        for t in (self._timer, self._ack_timer, self._pump_handle):
            if t is not None:
                t.cancel()
        self._timer = self._ack_timer = self._pump_handle = None
        self._inflight.clear()
        self._ooo.clear()
        self._buf.clear()
        self._off = 0
