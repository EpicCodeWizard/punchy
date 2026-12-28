"""The high-level API: :class:`Link` and :class:`Offer`.

::

    link = punchy.Link()
    offer = await link.generate_offer()          # give offer.to_string() to the peer
    await link.connect(their_offer)              # every method at once; returns on the first path
    report = await link.test_methods()           # latency plus throughput per method
    print(link.top(5))
    await link.send(b"reliable")                 # ordered, retransmitted
    await link.send_datagram(b"fast")            # may be lost
    data = await link.recv()

Everything ``Link`` does is built from public steps (:class:`punchy.engine.Agent` and
:class:`punchy.session.Session`), reachable through :attr:`Link.agent` and :attr:`Link.session`.
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import zlib
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

from . import log
from .config import Config
from .engine import PROTOCOL_VERSION, Agent, make_config
from .errors import ConnectError, LinkClosed, PunchyError
from .methods import THIRD_PARTY, MethodResult, method_info
from .paths import Path
from .session import LinkStats, PathInfo, Session, SpeedProgress, SpeedResult, Stream
from .signaling.base import Signaling

OFFER_PREFIX = "pno1."


class Offer:
    """One side's offer: keys, every candidate, router mappings, NAT facts, port predictions,
    listener ports, fingerprints, WebRTC SDP and capabilities. Carry it to the peer any way
    you like: :meth:`to_string` (copy-paste, chat, a file), :meth:`to_qr`, or :meth:`to_dict`."""

    def __init__(self, data: dict[str, Any]) -> None:
        if not isinstance(data, dict) or data.get("t") != "hello":
            raise ValueError("not a punchy offer")
        self.data = data

    @property
    def version(self) -> int:
        return int(self.data.get("v") or 0)

    @property
    def peer_id(self) -> str:
        """The offering side's public key (base64): the id used for role tie-breaks."""
        return str(self.data.get("pub") or "")

    def to_dict(self) -> dict[str, Any]:
        return dict(self.data)

    def to_string(self) -> str:
        """A compact, versioned, copy-paste friendly text form."""
        raw = json.dumps(self.data, separators=(",", ":")).encode()
        return OFFER_PREFIX + base64.urlsafe_b64encode(zlib.compress(raw, 9)).decode().rstrip("=")

    @classmethod
    def from_string(cls, text: str) -> Offer:
        t = "".join(text.split())
        if not t.startswith(OFFER_PREFIX):
            raise ValueError("not a punchy offer string")
        body = t[len(OFFER_PREFIX) :]
        try:
            data = json.loads(zlib.decompress(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))))
        except (ValueError, zlib.error) as e:
            raise ValueError(f"bad offer string: {e}") from e
        return cls(data)

    @classmethod
    def parse(cls, value: Offer | str | dict[str, Any]) -> Offer:
        """An Offer from an Offer, its string form or its dict form."""
        if isinstance(value, Offer):
            return value
        if isinstance(value, str):
            return cls.from_string(value)
        return cls(value)

    def to_qr(self, path: str | None = None, *, scale: int = 4) -> str:
        """Render as a QR code (``pip install punchy[qr]``). With ``path``: write a PNG or SVG
        there and return the path; without: return the code as terminal text."""
        from .extras.qr import render

        return render(self.to_string(), path, scale=scale)

    def __len__(self) -> int:
        return len(self.to_string())

    def __repr__(self) -> str:
        return f"<Offer v{self.version} {self.peer_id[:12]}... {len(self.data.get('cands') or [])} candidates>"


def parse_offer(value: Offer | str | dict[str, Any]) -> Offer:
    """Parse an offer from any of its forms."""
    return Offer.parse(value)


@dataclass(frozen=True)
class MethodSpeed:
    """One row of :meth:`Link.top` and :meth:`Link.test_methods`."""

    method: str
    latency_ms: float | None
    throughput_mbps: float | None
    """Goodput in Mbit/s: the slower of ``up_mbps`` and ``down_mbps`` when both were measured."""
    transport: str
    """``udp`` or ``tcp`` (or ``quic``, ``webrtc``, ``signaling``): what the path runs on."""
    reliable: str
    """How the reliable channel is carried: ``arq`` (punchy's ARQ over UDP), ``quic``,
    ``sctp`` (WebRTC) or ``tcp``."""
    datagrams: str
    """``native`` (real datagrams, may be lost) or ``emulated`` (sent reliably)."""
    third_party: str = ""
    """Set when the traffic may cross someone else's server (Teredo, overlay, relay, TURN)."""
    error: str = ""
    up_mbps: float | None = None
    """Goodput from this side to the peer (None when not measured)."""
    down_mbps: float | None = None
    """Goodput from the peer to this side (None when not measured, as with an older peer)."""

    def __str__(self) -> str:
        if self.throughput_mbps is None:
            return f"{self.method:<14} {self.error or 'not measured'}"
        lat = f"{self.latency_ms:.2f} ms" if self.latency_ms is not None else "?"
        tp = f"  [{self.third_party}]" if self.third_party else ""
        return f"{self.method:<14} {self.throughput_mbps:9.1f} Mbit/s  {lat:>10}  {self.transport}/{self.reliable}{tp}"


@dataclass(frozen=True)
class LinkEvent:
    """Something that happened to the link: ``path_change``, ``disconnect``, ``reconnect``,
    ``retest`` or ``closed``."""

    kind: str
    old: PathInfo | None = None
    new: PathInfo | None = None
    detail: str = ""


def _kinds(p: Path) -> tuple[str, str, str]:
    if p.kind == "udp":
        return "udp", "arq", "native"
    if p.kind == "quic":
        return "udp", "quic", "native"
    if p.kind == "webrtc":
        return "udp", "sctp", "native"
    if p.kind == "signaling":
        return "signaling", "tcp", "emulated"
    return "tcp", "tcp", "emulated"


@dataclass
class _Callbacks:
    message: list[Callable[[bytes], Any]] = field(default_factory=list)
    datagram: list[Callable[[bytes], Any]] = field(default_factory=list)


class Link:
    """A peer-to-peer link to one peer. Options are :class:`Config` fields as keyword
    arguments, or a ``config=`` object, e.g. ``Link(use_public_stun=False, timeout=5)``.

    Typical use: :meth:`generate_offer`, swap offers, :meth:`connect`, then
    :meth:`send`/:meth:`recv` and :meth:`send_datagram`/:meth:`recv_datagram`. In the
    background the link keeps every working path alive, moves to the next fastest when the
    active one fails (no reliable data is lost or repeated), re-tests periodically and
    re-races when everything dropped.
    """

    def __init__(self, config: Config | None = None, **options: Any) -> None:
        self.config = make_config(config, options)
        self.config.validate()
        log.setup(self.config.debug)
        self._log = log.get("link")
        self._agent: Agent | None = None
        self._offer: Offer | None = None
        self._session: Session | None = None
        self._events: list[asyncio.Queue[LinkEvent]] = []
        self._bg: list[asyncio.Task[Any]] = []
        self._cb = _Callbacks()
        self._pump_task: asyncio.Task[None] | None = None
        self._dpump_task: asyncio.Task[None] | None = None
        self.on_path_change: Callable[[PathInfo | None, PathInfo | None], Any] | None = None
        """Called as ``f(old, new)`` when reliable traffic moves to another path."""
        self.on_disconnect: Callable[[str], Any] | None = None
        """Called with a reason when every path is down (recovery starts)."""
        self.on_reconnect: Callable[[PathInfo], Any] | None = None
        """Called with the new path when a path is back after a disconnect."""
        self._down = False

    # steps -----------------------------------------------------------------------------------

    @property
    def agent(self) -> Agent:
        """The step-by-step engine (gather, accept, try_method, race, speed tests)."""
        if self._agent is None:
            self._agent = Agent(self.config)
        return self._agent

    @property
    def session(self) -> Session:
        """The data layer (paths, streams, speed tests). Exists once :meth:`connect` ran."""
        if self._session is None:
            raise LinkClosed("not connected yet")
        return self._session

    async def generate_offer(self, wait: float | None = None) -> Offer:
        """Bind sockets, gather every candidate (host, STUN, router mappings, relays), and
        return this side's offer. ``wait`` caps how long to wait for STUN and router answers
        (default ``config.gather_time``); later results reach the peer over the first path."""
        data = await self.agent.prepare(wait)
        self._offer = Offer(data)
        return self._offer

    @property
    def offer(self) -> Offer | None:
        """The offer from :meth:`generate_offer`."""
        return self._offer

    async def connect(
        self, remote_offer: Offer | str | dict[str, Any], *, methods: Iterable[str] | None = None
    ) -> None:
        """Try every method (or ``methods``) at once; return when the first path works.

        Raises :class:`ConnectError` (with ``.report``) when nothing works within
        ``config.timeout``, :class:`AuthError` when keys or identities do not match.
        """
        if self._offer is None:
            await self.generate_offer()
        remote = Offer.parse(remote_offer)
        if remote.version != PROTOCOL_VERSION:
            raise ConnectError(f"the peer's offer is version {remote.version}, this side speaks {PROTOCOL_VERSION}")
        agent = self.agent
        try:
            agent.accept(remote.data)
        except BaseException:
            await agent.abort()
            raise
        self._session = await agent.race(methods)
        self._started()

    async def connect_with(self, signaling: Signaling, *, methods: Iterable[str] | None = None) -> None:
        """Connect over a live signaling channel instead of a manual offer swap."""
        agent = Agent(self.config, signaling)
        self._agent = agent
        agent._wanted = list(methods) if methods is not None else None
        try:
            hello = await agent.prepare(wait=0.0)
            self._offer = Offer(hello)
            await signaling.send(hello)
            agent._recv_task = agent.loop.create_task(agent.recv_loop())
            self._session = await asyncio.wait_for(agent.wait_link(), self.config.timeout)
        except asyncio.TimeoutError:
            await agent.abort()
            raise ConnectError(agent._why(), agent.report()) from None
        except BaseException:
            await agent.abort()
            raise
        self._started()

    def _started(self) -> None:
        s = self.session
        s.on_path_change = self._path_changed
        loop = asyncio.get_running_loop()
        self._bg.append(loop.create_task(self._background()))
        if self._cb.message:
            self._ensure_pumps()

    # sending and receiving -------------------------------------------------------------------

    async def send(self, data: bytes | bytearray | memoryview) -> None:
        """Send one message reliably and in order (it survives path switches)."""
        await self.session.send(data)

    async def recv(self) -> bytes:
        """The next reliable message."""
        return await self.session.recv()

    async def send_datagram(self, data: bytes | bytearray | memoryview) -> None:
        """Send an unreliable datagram on the best datagram path (may be lost or reordered,
        and is dropped during a path switch). TCP-only links deliver it reliably."""
        self.session.send_datagram(data)

    async def recv_datagram(self) -> bytes:
        """The next datagram."""
        return await self.session.recv_datagram()

    async def open_stream(self) -> Stream:
        """A new reliable byte stream; the peer gets it from :meth:`accept_stream`."""
        return await self.session.open_stream()

    async def accept_stream(self) -> Stream:
        return await self.session.accept_stream()

    def __aiter__(self) -> AsyncIterator[bytes]:
        return self._messages()

    async def _messages(self) -> AsyncIterator[bytes]:
        while True:
            try:
                yield await self.recv()
            except LinkClosed:
                return

    async def datagrams(self) -> AsyncIterator[bytes]:
        """Iterate over received datagrams until the link closes."""
        while True:
            try:
                yield await self.recv_datagram()
            except LinkClosed:
                return

    def on_message(self, fn: Callable[[bytes], Any]) -> Callable[[bytes], Any]:
        """Register a callback (plain or async) for every reliable message. Usable as a
        decorator. Callbacks and :meth:`recv` compete for messages: use one or the other."""
        self._cb.message.append(fn)
        if self._session is not None:
            self._ensure_pumps()
        return fn

    def on_datagram(self, fn: Callable[[bytes], Any]) -> Callable[[bytes], Any]:
        """Register a callback for every datagram (see :meth:`on_message`)."""
        self._cb.datagram.append(fn)
        if self._session is not None:
            self._ensure_pumps()
        return fn

    def _ensure_pumps(self) -> None:
        loop = asyncio.get_running_loop()
        if self._cb.message and self._pump_task is None:
            self._pump_task = loop.create_task(self._pump(self.recv, self._cb.message))
        if self._cb.datagram and self._dpump_task is None:
            self._dpump_task = loop.create_task(self._pump(self.recv_datagram, self._cb.datagram))

    async def _pump(self, get: Callable[[], Awaitable[bytes]], fns: list[Callable[[bytes], Any]]) -> None:
        while True:
            try:
                data = await get()
            except (LinkClosed, asyncio.CancelledError):
                return
            for fn in list(fns):
                try:
                    r = fn(data)
                    if asyncio.iscoroutine(r):
                        await r
                except Exception:
                    pass

    # testing and ranking ---------------------------------------------------------------------

    async def test_methods(
        self,
        methods: Iterable[str] | None = None,
        *,
        nbytes: int | None = None,
        wait: float = 1.0,
        timeout: float | None = None,
        on_progress: Callable[[SpeedProgress], Any] | None = None,
    ) -> list[MethodSpeed]:
        """Speed test every working method (or only ``methods``): latency plus throughput.

        Methods asked for that have not been tried yet are tried first (up to ``wait``
        seconds for them to connect). The link then moves to the fastest. Returns the rows
        fastest first, failures last.

        Either side may call this, even both at once; both end up with the same ranking,
        :meth:`top` and active path. Only the controlling side measures: a call on the other
        side asks it to run the test (with ``methods`` and ``nbytes``) and waits for the
        result, up to ``timeout`` seconds (default: a bound that grows with the number of
        methods), then raises :class:`PunchyError`. A call while a test is already running
        (from either side, or the automatic one after connecting) waits for that test's
        result instead of starting another.

        Each method is measured in both directions, one direction at a time: ``nbytes``
        (default ``config.speed_bytes``) each way, ``config.speed_parallel`` methods at once.
        Latency is the median round trip of 5 echoes. Methods are ranked by their slower
        direction: ``throughput_mbps`` is the smaller of ``up_mbps`` and ``down_mbps``.

        With a peer running an older punchy, which does not answer the feature query within
        a few seconds, this falls back to the old behaviour: the calling side measures only
        its own sending direction and tells the peer the ranking.

        ``on_progress`` is called with a :class:`SpeedProgress` as each method's test starts
        (``start``), moves (``progress``: bytes done of the total, up first, then down; at
        most every 50 ms per method) and ends (``done``: latency, up and down Mbit/s, or the
        error). Joining a test already running, it first gets the events so far. On the side
        that does not control the test, the controlling peer forwards its events (at most
        every 200 ms per method, ``remote`` set, up and down seen from this side); a peer on
        punchy 0.2.0 or older forwards none, so only the result comes back. The callback runs
        on the event loop and must not block.
        """
        agent = self.agent
        s = self.session
        if on_progress is not None:
            agent.add_progress_listener(on_progress)
        try:
            return await self._test_methods(agent, s, methods, nbytes, wait, timeout)
        finally:
            if on_progress is not None:
                agent.remove_progress_listener(on_progress)

    async def _test_methods(
        self,
        agent: Agent,
        s: Session,
        methods: Iterable[str] | None,
        nbytes: int | None,
        wait: float,
        timeout: float | None,
    ) -> list[MethodSpeed]:
        want = list(methods) if methods is not None else None
        controlling = agent.keys is not None and agent.keys.controlling
        running = agent._round if controlling else agent._request
        if running is not None and not running.done():
            pass  # join the round in progress below without delaying it
        elif want is not None:
            fresh = [m for m in want if agent.results.get(m) and agent.results[m].status not in ("ok",)]
            if fresh:
                agent.restart_attempts(fresh)
                end = asyncio.get_running_loop().time() + wait
                while asyncio.get_running_loop().time() < end and any(
                    agent.results[m].status == "pending" for m in fresh
                ):
                    await asyncio.sleep(0.05)
        got = None if controlling else await agent.request_round(want, nbytes, timeout)
        if got is not None:
            rows = [self._row_for(m, r) for m, r in got]
        else:
            # a short settle for late paths, inside the round so a request arriving meanwhile joins it
            settle = min(wait, 0.5) if want is None and agent.stopping is False else 0.0
            ranked = await agent.test_round(want, nbytes, settle=settle)
            rows = [self._row(p, r) for p, r in ranked]
        if self._log.isEnabledFor(logging.DEBUG):
            self._log.debug("top 5: %s", "; ".join(str(r) for r in self.top(5)))
        self._emit(LinkEvent("retest", None, s.path, f"{len(rows)} methods measured"))
        return rows

    def _row_for(self, method: str, r: SpeedResult) -> MethodSpeed:
        p = self.agent.match_path(method)
        if p is not None:
            return self._row(p, r)
        info = method_info(method)
        transport = info.transport if info else ""
        return MethodSpeed(
            method=method,
            latency_ms=r.latency_ms,
            throughput_mbps=r.throughput_mbps,
            transport="udp" if transport in ("quic", "webrtc") else transport,
            reliable={"udp": "arq", "quic": "quic", "webrtc": "sctp"}.get(transport, "tcp"),
            datagrams="native" if transport in ("udp", "quic", "webrtc") else "emulated",
            third_party=THIRD_PARTY.get(method, ""),
            error=r.error,
            up_mbps=r.up_mbps,
            down_mbps=r.down_mbps,
        )

    def _row(self, p: Path, r: SpeedResult | None) -> MethodSpeed:
        transport, reliable, dgram = _kinds(p)
        return MethodSpeed(
            method=p.method,
            latency_ms=r.latency_ms if r else (p.min_rtt * 1000 if p.min_rtt else None),
            throughput_mbps=r.throughput_mbps if r else None,
            transport=transport,
            reliable=reliable,
            datagrams=dgram,
            third_party=THIRD_PARTY.get(p.method, ""),
            error=r.error if r else "",
            up_mbps=r.up_mbps if r else None,
            down_mbps=r.down_mbps if r else None,
        )

    def top(self, n: int = 5) -> list[MethodSpeed]:
        """The ``n`` fastest working methods right now (measured ones first, by throughput
        with latency breaking near-ties; unmeasured ones after, by round trip)."""
        if self._session is None or self._session.closed:
            return []
        agent = self.agent
        rows: list[MethodSpeed] = []
        for p in agent.best_paths():
            rows.append(self._row(p, agent.speed.get(p.method)))
        measured = [r for r in rows if r.throughput_mbps is not None]
        rest = [r for r in rows if r.throughput_mbps is None]
        best = max((r.throughput_mbps or 0 for r in measured), default=0)

        def key(r: MethodSpeed) -> tuple[float, float, str]:
            tp = r.throughput_mbps or 0
            band = 0.0 if tp >= best * (1 - self.config.switch_margin) else -tp
            return (band, r.latency_ms if r.latency_ms is not None else 1e9, r.method)

        # the method name breaks exact ties, so both sides list equal numbers in one order
        measured.sort(key=lambda r: (-(r.throughput_mbps or 0), r.method))
        if measured:
            near = [r for r in measured if (r.throughput_mbps or 0) >= best * (1 - self.config.switch_margin)]
            far = [r for r in measured if r not in near]
            near.sort(key=key)
            measured = near + far
        rest.sort(key=lambda r: (r.latency_ms if r.latency_ms is not None else 1e9, r.method))
        return (measured + rest)[:n]

    @property
    def is_connected(self) -> bool:
        """True while at least one path to the peer works."""
        s = self._session
        return s is not None and not s.closed and s._rpath is not None

    @property
    def path(self) -> PathInfo | None:
        """The path reliable data uses now."""
        return self._session.path if self._session else None

    @property
    def paths(self) -> list[PathInfo]:
        return self._session.paths if self._session else []

    @property
    def report(self) -> list[MethodResult]:
        """What every method did: status, connect time, round trip, speed, error."""
        return self.agent.report()

    @property
    def stats(self) -> LinkStats:
        return self.session.stats

    @property
    def sas(self) -> str:
        """Six digits; both sides show the same unless someone is in the middle."""
        return self.session.sas

    @property
    def peer_identity(self) -> bytes | None:
        return self.session.peer_identity

    def use_method(self, method: str) -> None:
        """Pin reliable traffic to ``method``'s best path now."""
        self.session.use_path(method)

    # events and background ---------------------------------------------------------------------

    async def events(self) -> AsyncIterator[LinkEvent]:
        """Path changes, disconnects, reconnects and re-tests as they happen."""
        q: asyncio.Queue[LinkEvent] = asyncio.Queue()
        self._events.append(q)
        try:
            while True:
                ev = await q.get()
                yield ev
                if ev.kind == "closed":
                    return
        finally:
            self._events.remove(q)

    def _emit(self, ev: LinkEvent) -> None:
        for q in self._events:
            q.put_nowait(ev)

    def _call(self, fn: Callable[..., Any] | None, *args: Any) -> None:
        if fn is None:
            return
        try:
            r = fn(*args)
            if asyncio.iscoroutine(r):
                asyncio.get_running_loop().create_task(r)
        except Exception:
            pass

    def _path_changed(self, old: PathInfo | None, new: PathInfo | None) -> None:
        self._emit(LinkEvent("path_change", old, new))
        self._call(self.on_path_change, old, new)
        if new is None and not self._down and self._session is not None and not self._session.closed:
            self._down = True
            self._log.info("disconnected: re-racing every method for up to %g s", self.config.recover_time)
            self._emit(LinkEvent("disconnect", old, None, "every path is down; re-racing"))
            self._call(self.on_disconnect, "every path is down")
            self.agent.restart_attempts()
        elif new is not None and self._down:
            self._down = False
            self._log.info("reconnected on %s", new.method)
            self._emit(LinkEvent("reconnect", old, new))
            self._call(self.on_reconnect, new)

    async def _background(self) -> None:
        agent = self.agent
        s = self.session
        cfg = self.config
        try:
            if cfg.speed_test and agent.keys is not None and agent.keys.controlling:
                try:
                    await asyncio.wait_for(s.wait_closed(), min(cfg.upgrade_time, 2.0))
                    return
                except asyncio.TimeoutError:
                    pass
                try:
                    # skipped when test_methods already ran a round (or joins the one running)
                    if agent._round is None or not agent._round.done():
                        await agent.test_round()
                except (PunchyError, OSError):
                    pass
            linger = asyncio.get_running_loop().create_task(agent.linger())
            while cfg.retest_interval > 0:
                try:
                    await asyncio.wait_for(s.wait_closed(), cfg.retest_interval)
                    break
                except asyncio.TimeoutError:
                    pass
                if agent.keys is not None and agent.keys.controlling:
                    failed = [r.name for r in agent.report() if r.status == "failed"]
                    self._log.debug("periodic re-test: retrying %d failed methods, then re-measuring", len(failed))
                    if failed:
                        agent.restart_attempts(failed)
                        await asyncio.sleep(min(3.0, cfg.timeout))
                    try:
                        await agent.test_round()
                    except (PunchyError, OSError):
                        pass
                    self._emit(LinkEvent("retest", None, s.path))
            await linger
        except asyncio.CancelledError:
            pass
        finally:
            if s.closed:
                self._emit(LinkEvent("closed", None, None, s.close_reason))

    async def wait_closed(self) -> None:
        await self.session.wait_closed()

    async def close(self) -> None:
        """Flush, tell the peer, and release every socket and router mapping."""
        for t in self._bg:
            t.cancel()
        for pump in (self._pump_task, self._dpump_task):
            if pump is not None:
                pump.cancel()
        if self._session is not None:
            await self._session.close()
            self._emit(LinkEvent("closed", None, None, self._session.close_reason))
        elif self._agent is not None:
            await self._agent.abort()

    async def __aenter__(self) -> Link:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.close()

    def __repr__(self) -> str:
        state = "connected" if self.is_connected else ("closed" if self._session and self._session.closed else "idle")
        return f"<Link {state} {self.path or ''}>"


async def test_method(link: Link, method: str, timeout: float | None = None) -> MethodResult:
    """Try one method on a link whose offer was accepted (``link.agent.try_method``)."""
    if method_info(method) is None:
        raise ValueError(f"unknown method {method!r}")
    return await link.agent.try_method(method, timeout)
