"""The connect engine: gather, build the offer, race every method, keep the best.

Two ways in, same engine:

* Offer mode (:class:`punchy.Link`): each side builds an offer (keys, every candidate, router
  mappings, NAT facts, port predictions, listener ports, TLS and QUIC fingerprints, WebRTC
  SDP, relay allocations) and the application carries the offers across however it likes.
  ``connect(remote_offer)`` then tries every method at once. The first path that works becomes
  the channel for everything still to say (late candidates, the address the peer saw us at,
  the WebRTC answer, the speed-test verdict).
* Signaling mode (:func:`connect`): the offer travels over a live
  :class:`~punchy.signaling.Signaling` channel and later messages trickle over it.

After the race each working method is speed tested (latency plus throughput) and the link
moves to the fastest.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import hmac
import logging
import os
import random
import socket
import time
from collections.abc import Callable, Coroutine, Iterable
from typing import Any

from . import _preload, crypto, discovery, log, netinfo, stun, wrappers
from .candidates import Candidate
from .config import EXTERNAL_DISABLED, Config
from .errors import AuthError, ConnectError, LinkClosed, PunchyError, SignalingError
from .methods import METHOD_NAMES, METHODS, MethodResult, method_info
from .paths import LinkHooks, Path, SendState, TcpPath, UdpMux, UdpPath, fmt_addr
from .portmap import Mapping, default_gateway6, map_ports
from .session import Session, SpeedProgress, SpeedResult, rank_paths
from .signaling.base import Message, Signaling
from .tlsutil import Cert, client_context, pin_ok
from .transport import ByteTransport, attach_pipe
from .udp import UdpEndpoint

PROTOCOL_VERSION = 1
FEATURES = ("rtest", "treq", "prog")
"""Optional control messages this side understands (told to the peer when it asks):
``rtest``, sending test data on request (``spd_send``) so the peer can measure the
direction towards itself; ``treq``, running a speed test on the peer's request (``test_req``);
``prog``, forwarding speed test progress (``prog``) to a peer that asked for it."""
PROGRESS_INTERVAL = 0.05
"""Seconds between two ``progress`` events of one method for local listeners."""
PROGRESS_FORWARD_INTERVAL = 0.2
"""Seconds between two ``progress`` events of one method sent to the peer over signaling."""
FEATURE_TIMEOUT = 3.0
"""Seconds to wait for the peer's feature list. No answer: an older punchy, which gets the
one-direction speed test."""
_SCHEDULE = (0.0, 0.05, 0.1, 0.2, 0.3, 0.5, 0.8)
_PUBLIC_TCP = ("pp", "upnp", "natpmp", "pcp", "public", "srflx")
_HOSTISH = ("host", "public", "overlay")
QUIC_METHODS = ("quic", "quicdg", "quic-punch")
WEBRTC_METHODS = ("webrtc", "webrtcu")
# start offsets (seconds) of the heavier methods, so the cheap direct checks get the first
# milliseconds of the event loop; candidate checks, broadcast and multicast start at once
_TIER_DELAY = {
    "tfo": 0.02,
    "tls": 0.04,
    "http": 0.04,
    "ws": 0.04,
    "https": 0.06,
    "wss": 0.06,
    "ssdp": 0.08,
    "wsd": 0.08,
    "bonjour": 0.1,
    "mdnsname": 0.08,
    "llmnr": 0.08,
    "netbios": 0.08,
    "icmp": 0.1,
    "tunnel": 0.05,
    "relay": 0.0,
}


def _cand_text(c: Candidate) -> str:
    return f"{c.proto}/{c.type} {fmt_addr((c.ip, c.port))}"


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _unb64(s: Any) -> bytes:
    if not isinstance(s, str):
        raise ValueError("expected base64 text")
    return base64.b64decode(s, validate=True)


def predict_ports(nat: stun.NatInfo, count: int = 24) -> list[tuple[str, int]]:
    """Where a sequential symmetric NAT will put its next mappings (empty for other NATs)."""
    if not nat.symmetric or not nat.delta or nat.mapped_b is None:
        return []
    ip, base = nat.mapped_b
    out = []
    for k in range(1, count + 1):
        port = (base + nat.delta * k) % 65536
        if port >= 1024:
            out.append((ip, port))
    return out


class _LinkProxy(LinkHooks):
    """Forwards path callbacks to the agent's session before it exists (early inbound TCP)."""

    def __init__(self, agent: Agent) -> None:
        self._agent = agent

    def _on_frame(self, path: Path, frame: bytes) -> None:
        if self._agent.link is not None:
            self._agent.link._on_frame(path, frame)

    def _on_datagram(self, path: Path, data: bytes) -> None:
        if self._agent.link is not None:
            self._agent.link._on_datagram(path, data)

    def _path_dead(self, path: Path) -> None:
        if self._agent.link is not None:
            self._agent.link._path_dead(path)

    def _wake_writers(self) -> None:
        if self._agent.link is not None:
            self._agent.link._wake_writers()


class _SignalPipe:
    """A byte pipe over signaling messages (``{"t": "tun", "d": base64}``), sent in order."""

    def __init__(self, agent: Agent) -> None:
        self.agent = agent
        self._in: asyncio.Queue[bytes] = asyncio.Queue()
        self._out: asyncio.Queue[bytes | None] = asyncio.Queue()
        self._closed = False
        self._sender = agent.loop.create_task(self._send_loop())

    def on_message(self, msg: Message) -> None:
        try:
            data = _unb64(msg.get("d"))
        except ValueError:
            return
        if data:
            self._in.put_nowait(data)

    async def _send_loop(self) -> None:
        while True:
            data = await self._out.get()
            if data is None:
                return
            while not self._out.empty():
                more = self._out.get_nowait()
                if more is None:
                    await self.agent.signal({"t": "tun", "d": _b64(data)}, via_signaling=True)
                    return
                data += more
            await self.agent.signal({"t": "tun", "d": _b64(data)}, via_signaling=True)

    def write(self, data: bytes) -> None:
        if not self._closed:
            self._out.put_nowait(bytes(data))

    async def read(self) -> bytes:
        return await self._in.get()

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._out.put_nowait(None)
            self._in.put_nowait(b"")


class _RelayHandshake(asyncio.Protocol):
    """Sends the punchy relay line, waits for ``OK``, then hands the transport over."""

    def __init__(self, line: bytes) -> None:
        self.line = line
        self.buf = bytearray()
        self.t: asyncio.Transport | None = None
        self.result: asyncio.Future[tuple[asyncio.Transport, bytes]] = asyncio.get_running_loop().create_future()
        self.extra = bytearray()

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.t = transport  # type: ignore[assignment]
        transport.write(self.line)  # type: ignore[attr-defined]

    def data_received(self, data: bytes) -> None:
        if self.result.done():
            self.extra += data
            return
        self.buf += data
        nl = self.buf.find(b"\n")
        if nl < 0:
            if len(self.buf) > 256:
                self.result.set_exception(OSError("bad relay answer"))
            return
        line = bytes(self.buf[:nl]).strip()
        if line != b"OK":
            self.result.set_exception(OSError(f"relay refused: {line.decode(errors='replace')[:80]}"))
            return
        assert self.t is not None
        self.result.set_result((self.t, bytes(self.buf[nl + 1 :])))

    def connection_lost(self, exc: Exception | None) -> None:
        if not self.result.done():
            self.result.set_exception(OSError("relay closed the connection"))


class Agent:
    """One peer's connect machinery. Public use goes through :class:`punchy.Link` and
    :func:`punchy.connect`; every step here is also callable on its own."""

    _wanted: Iterable[str] | None = None

    def __init__(self, cfg: Config, sig: Signaling | None = None) -> None:
        cfg.validate()
        log.setup(cfg.debug)
        self.cfg = cfg
        self.sig = sig
        self.loop = asyncio.get_running_loop()
        self.t0 = self.loop.time()
        self._t0p = time.perf_counter()
        self.eph = crypto.Ephemeral()
        self.peer_id = _b64(self.eph.public)
        self.sid = hashlib.sha256(self.eph.public).hexdigest()[:16]
        self.log = log.get("engine", self.sid[:6])
        self.keys: crypto.KeySchedule | None = None
        self.link: Session | None = None
        self.mux: UdpMux | None = None
        self.proxy = _LinkProxy(self)
        self.results: dict[str, MethodResult] = {}
        for m in METHODS:
            r = MethodResult(m.name)
            if not cfg.allows(m.name):
                r.status = "skipped"
                r.detail = EXTERNAL_DISABLED if not cfg.external_ok(m.name) else "disabled in config"
            self.results[m.name] = r
        self.tried: set[str] = set()
        self.active: set[str] = set()
        self.ep4: UdpEndpoint | None = None
        self.ep6: UdpEndpoint | None = None
        self.extra_eps: list[UdpEndpoint] = []
        self.turns: list[Any] = []
        self.tcp_port = 0
        self.tls_port = 0
        self.tcp_socks: list[socket.socket] = []
        self.tcp_servers: list[asyncio.AbstractServer] = []
        self.responders: list[Any] = []
        self.bonjour: Any = None
        self.cert: Cert | None = None
        self.local_cands: list[Candidate] = []
        self.remote_cands: set[Candidate] = set()
        self.addr_methods: dict[tuple[str, int, int], str] = {}
        self.tasks: set[asyncio.Task[Any]] = set()
        self.my_nat: stun.NatInfo | None = None
        self.peer_nat: stun.NatInfo | None = None
        self.my_public_ip: str | None = None
        self.mappings: list[Mapping] = []
        self._keys_waiters: list[Callable[[], None]] = []
        self.peer_offer: Message | None = None
        self.peer_listen = True
        self.stopping = False
        self._cleaned = False
        self._bound = False
        self._changed = asyncio.Event()
        self._fatal: BaseException | None = None
        self._early: list[Message] = []
        self._done: set[str] = set()
        self._started: set[str] = set()
        self._launched_cands: set[tuple[Candidate, str]] = set()
        self.signal_handlers: dict[str, Callable[[Message], Any]] = {}
        self.extras: list[Any] = []
        self.observed: list[tuple[str, int]] = []
        self.transport_info: dict[str, Any] = {}
        self.tunnel_path: TcpPath | None = None
        self._recv_task: asyncio.Task[None] | None = None
        self._pre_ctrl: list[Message] = []
        self._gather_task: asyncio.Task[None] | None = None
        self._extras_ready = False
        self.speed: dict[str, SpeedResult] = {}
        self.peer_features: set[str] | None = None
        """What the peer said it understands (see :data:`FEATURES`); None until it answers,
        empty when it never did (an older punchy)."""
        self._feat_event = asyncio.Event()
        self._feat_asked = False
        self._round: asyncio.Task[list[tuple[Path, SpeedResult]]] | None = None
        self._request: asyncio.Task[list[tuple[str, SpeedResult]] | None] | None = None
        self._req_waits: dict[str, asyncio.Future[Message]] = {}
        self._progress_listeners: list[Callable[[SpeedProgress], Any]] = []
        self._progress_state: dict[str, list[SpeedProgress]] = {}
        self._progress_last: dict[str, float] = {}
        self._progress_fwd_last: dict[str, float] = {}
        self._peer_watching = 0
        self._test_tasks: set[asyncio.Task[Any]] = set()

    # results ------------------------------------------------------------------------------

    def _ms(self) -> float:
        return (time.perf_counter() - self._t0p) * 1000

    def attempted(self, method: str) -> None:
        if method not in self.tried:
            self.log.debug("start %s", method)
        self.tried.add(method)

    def ok(self, method: str, rtt: float | None = None, detail: str = "") -> None:
        r = self.results.get(method)
        if r is None:
            r = self.results[method] = MethodResult(method)
        self.tried.add(method)
        if r.status != "ok":
            r.status = "ok"
            r.ms = self._ms()
            r.detail = detail
            if self.log.isEnabledFor(logging.DEBUG):
                self.log.debug(
                    "%s ok after %.1f ms%s%s",
                    method,
                    r.ms,
                    f", rtt {rtt * 1000:.2f} ms" if rtt is not None else "",
                    f" ({detail})" if detail else "",
                )
        if rtt is not None:
            r.rtt_ms = rtt * 1000 if r.rtt_ms is None else min(r.rtt_ms, rtt * 1000)
        self._changed.set()

    def fail(self, method: str, detail: str) -> None:
        r = self.results.get(method)
        if r is None:
            r = self.results[method] = MethodResult(method)
        self.tried.add(method)
        if r.status == "ok" or (r.status == "skipped" and r.detail.startswith("disabled")):
            return
        if r.status != "failed":
            self.log.debug("%s failed: %s", method, detail)
        r.status = "failed"
        r.detail = detail
        self._changed.set()

    def skip(self, method: str, detail: str) -> None:
        r = self.results.get(method)
        if r is not None and r.status == "pending":
            self.log.debug("%s skipped: %s", method, detail)
            r.status, r.detail = "skipped", detail
            self._changed.set()

    def report(self) -> list[MethodResult]:
        return list(self.results.values())

    def _finalize(self) -> None:
        for name, r in self.results.items():
            if r.status == "pending":
                if name in self.tried:
                    r.status, r.detail = "failed", r.detail or "no answer"
                else:
                    r.status, r.detail = "skipped", r.detail or "not applicable (no candidate of this kind)"

    # lifecycle ----------------------------------------------------------------------------

    def spawn(self, coro: Coroutine[Any, Any, Any]) -> asyncio.Task[Any]:
        t = self.loop.create_task(coro)
        self.tasks.add(t)
        t.add_done_callback(self._task_done)
        return t

    def _task_done(self, t: asyncio.Task[Any]) -> None:
        self.tasks.discard(t)
        if not t.cancelled() and isinstance(t.exception(), AuthError):
            self._set_fatal(t.exception())  # type: ignore[arg-type]

    def _set_fatal(self, exc: BaseException) -> None:
        if self._fatal is None:
            self._fatal = exc
        self._changed.set()

    def _window_left(self) -> float:
        return self.t0 + self.cfg.timeout + self.cfg.upgrade_time - self.loop.time()

    # step 1: sockets and local candidates --------------------------------------------------

    async def bind(self) -> None:
        """Bind the UDP sockets, the TCP and TLS listeners and the discovery responders."""
        if self._bound:
            return
        self._bound = True
        self._preload()
        cfg = self.cfg
        if cfg.ipv4:
            self.ep4 = await UdpEndpoint.bind(socket.AF_INET, cfg.udp_port, broadcast=True)
            self.ep4.label = "udp4"
        if cfg.ipv6 and socket.has_ipv6:
            want = cfg.udp_port or (self.ep4.local_port if self.ep4 else 0)
            for port in (want, 0):
                try:
                    self.ep6 = await UdpEndpoint.bind(socket.AF_INET6, port)
                    self.ep6.label = "udp6"
                    break
                except OSError:
                    continue
        if self.ep4 is None and self.ep6 is None:
            raise ConnectError("could not bind any UDP socket")
        if cfg.discovery:
            for ep, join in ((self.ep4, discovery.join_multicast4), (self.ep6, discovery.join_multicast6)):
                sock = ep.transport.get_extra_info("socket") if ep and ep.transport else None
                if sock is not None:
                    try:
                        join(sock)
                    except OSError:
                        pass
        base = cfg.tcp_port or (self.ep4.local_port if self.ep4 else self.ep6.local_port if self.ep6 else 0)
        for port in (base, 0):
            try:
                self._bind_tcp(port)
                break
            except OSError:
                for s in self.tcp_socks:
                    s.close()
                self.tcp_socks.clear()
        if cfg.tcp_listen:
            for s in self.tcp_socks:
                wrappers.enable_tfo_listener(s)
                s.listen(128)
                srv = await self.loop.create_server(
                    lambda: wrappers.SniffProtocol(self._make_path, self._on_inbound, False), sock=s
                )
                self.tcp_servers.append(srv)
            self.tcp_socks = []
            if any(cfg.allows(m) for m in ("tls", "https", "wss")):
                self.cert = Cert()
                try:
                    srv = await self.loop.create_server(
                        lambda: wrappers.SniffProtocol(self._make_path, self._on_inbound, True),
                        "0.0.0.0" if cfg.ipv4 else "::",
                        0,
                        ssl=self.cert.server_context(),
                    )
                    self.tcp_servers.append(srv)
                    self.tls_port = srv.sockets[0].getsockname()[1]
                except OSError:
                    self.tls_port = 0
        if cfg.discovery and self.tcp_port:
            for kind in ("ssdp", "wsd"):
                if cfg.allows(kind):
                    try:
                        self.responders.append(await discovery.start_responder(self.sid, self.tcp_port, kind))
                    except OSError as e:
                        self.results[kind].detail = f"responder not started: {e}"
            if cfg.allows("bonjour"):
                try:
                    self.bonjour = discovery.Bonjour()
                    # registration probes the network for about a second: never hold the offer for it
                    self._bonjour_task = self.spawn(self._register_bonjour())
                except Exception as e:
                    self.bonjour = None
                    self.fail("bonjour", f"mDNS service registration did not start: {e}")

    async def _register_bonjour(self) -> None:
        ips = [a.ip for a in netinfo.local_addresses(self.cfg.loopback) if a.family == socket.AF_INET]
        try:
            await asyncio.wait_for(self.bonjour.register(self.sid, self.tcp_port, ips[:8]), 5.0)
        except Exception as e:
            self.fail("bonjour", f"mDNS registration failed: {e}")

    def _bind_tcp(self, port: int) -> None:
        fams: list[int] = []
        if self.cfg.ipv4:
            fams.append(socket.AF_INET)
        if self.cfg.ipv6 and socket.has_ipv6:
            fams.append(socket.AF_INET6)
        for fam in fams:
            s = socket.socket(fam, socket.SOCK_STREAM)
            try:
                _reuse(s)
                if fam == socket.AF_INET6:
                    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                s.bind(("::" if fam == socket.AF_INET6 else "0.0.0.0", port))
            except OSError:
                s.close()
                if fam == socket.AF_INET6 and self.tcp_socks:
                    continue
                raise
            s.setblocking(False)
            port = s.getsockname()[1]
            self.tcp_port = port
            self.tcp_socks.append(s)

    def gather_local_candidates(self) -> list[Candidate]:
        """Host candidates on every interface (IPv4, IPv6 global, ULA and link-local)."""
        cfg = self.cfg
        if cfg.local_ips is not None:
            addrs = [netinfo.LocalAddress(ip, netinfo.family_of(ip), 0, 0, "configured") for ip in cfg.local_ips]
        else:
            addrs = netinfo.local_addresses(include_loopback=cfg.loopback)
        out: list[Candidate] = []
        for a in addrs:
            t = a.type
            if t == "loopback":
                t = "host" if a.family == socket.AF_INET else "ipv6"
            if t == "unknown":
                continue
            ep = self.ep4 if a.family == socket.AF_INET else self.ep6
            if ep is None:
                continue
            out.append(Candidate("udp", a.ip, ep.local_port, t))
            if self.tcp_port:
                out.append(Candidate("tcp", a.ip, self.tcp_port, t))
        out.sort(key=lambda c: (c.proto != "udp", c.order))
        for c in out:
            if c not in self.local_cands:
                self.local_cands.append(c)
        if self.log.isEnabledFor(logging.DEBUG):
            self.log.debug("%d host candidates: %s", len(out), ", ".join(_cand_text(c) for c in out))
        return out

    # step 2: reflexive addresses, router mappings, relay allocations ---------------------------

    async def discover_nat(self) -> stun.NatInfo:
        """STUN (unless switched off): the public address and the NAT type."""
        ep = self.ep4
        servers_cfg = self.cfg.stun_list()
        if ep is None or not servers_cfg:
            if self.my_nat is None:
                self.my_nat = stun.NatInfo(type="unknown", detail="STUN off; the address is learned from the peer")
            return self.my_nat
        servers = await stun.resolve_servers(list(servers_cfg))
        results: list[tuple[tuple[str, int], tuple[str, int]]] = []
        first = True

        async def q(s: tuple[str, int]) -> tuple[tuple[str, int], tuple[str, int] | None]:
            return s, await ep.stun_query(s)

        for fut in asyncio.as_completed([q(s) for s in servers]):
            s, mapped = await fut
            if mapped is None:
                continue
            results.append((s, mapped))
            if first:
                first = False
                self.my_public_ip = mapped[0]
                new = [Candidate("udp", mapped[0], mapped[1], "srflx")]
                if self.tcp_port:
                    new.append(Candidate("tcp", mapped[0], self.tcp_port, "pp"))
                if mapped[0] not in {c.ip for c in self.local_cands}:
                    await self._add_local(new)
        local_ips = {a.ip for a in netinfo.local_addresses()}
        self.my_nat = stun.classify(ep.local_port, local_ips, results)
        nat = self.my_nat
        self.log.debug(
            "NAT %s, public %s from %d of %d STUN servers (%s)",
            nat.type,
            fmt_addr(nat.mapped) if nat.mapped else "?",
            len(results),
            len(servers),
            nat.detail,
        )
        return self.my_nat

    async def map_router_ports(self) -> list[Mapping]:
        """Ask the router (NAT-PMP, PCP incl. IPv6 pinholes, UPnP-IGD) to forward our ports."""
        cfg = self.cfg
        if not cfg.port_mapping or not any(
            cfg.allows(f"{p}-{m}") for p in ("udp", "tcp") for m in ("upnp", "natpmp", "pcp")
        ):
            return []
        local_ip = netinfo.primary_ipv4() if self.ep4 else None
        gateways = [cfg.gateway] if cfg.gateway else (netinfo.gateway_guesses() if local_ip else [])
        local6 = gw6 = None
        if self.ep6 is not None:
            local6 = next(
                (a.ip for a in netinfo.local_addresses() if a.family == socket.AF_INET6 and a.type == "ipv6"), None
            )
            if local6:
                gw6 = cfg.gateway6 or default_gateway6()
        ports: list[tuple[str, int]] = []
        if self.ep4:
            ports.append(("udp", self.ep4.local_port))
        if self.tcp_port:
            ports.append(("tcp", self.tcp_port))
        got: list[Mapping] = []

        def on_mapping(m: Mapping) -> None:
            self.log.debug(
                "router mapping %s %s port %d -> %s:%d",
                m.method,
                m.protocol,
                m.internal_port,
                m.external_ip,
                m.external_port,
            )
            self.mappings.append(m)
            got.append(m)
            self.spawn(self._add_local([Candidate(m.protocol, m.external_ip, m.external_port, m.method)]))

        await map_ports(
            local_ip,
            gateways,
            ports,
            pmp_port=cfg.pmp_port,
            upnp=cfg.upnp,
            local_ip6=local6,
            gateway6=gw6,
            on_mapping=on_mapping,
        )
        self.log.debug("router port mapping done: %d mappings (gateways %s)", len(got), gateways or "none found")
        return got

    async def allocate_relays(self) -> list[Candidate]:
        """Allocate a relayed address on each configured TURN server (opt-in)."""
        out: list[Candidate] = []
        urls = [u for u in self.cfg.relay_list() if u.startswith(("turn:", "turns:"))]
        if not urls:
            return out
        from .turn import TurnEndpoint, parse_turn_url

        async def one(url: str) -> None:
            try:
                spec = parse_turn_url(url)
            except ValueError as e:
                self.fail("turn-udp", f"{url}: {e}")
                return
            method = "turn-tcp" if spec.transport == "tcp" else "turn-udp"
            if not self.cfg.allows(method):
                return
            self.attempted(method)
            try:
                ep = await asyncio.wait_for(TurnEndpoint.allocate(spec), 6.0)
            except (OSError, asyncio.TimeoutError, ValueError) as e:
                self.fail(method, f"allocation on {spec.host}:{spec.port} failed: {e or type(e).__name__}")
                return
            ep.label = method
            self.turns.append(ep)
            ip, port = ep.relayed
            c = Candidate("udp", ip, port, "relay")
            out.append(c)
            if self.mux is not None:
                ep.handler = self.mux.on_packet
            await self._add_local([c])

        await asyncio.gather(*(one(u) for u in urls))
        return out

    async def _gather(self) -> None:
        await asyncio.gather(
            self._nat_and_send(), self.map_router_ports(), self.allocate_relays(), return_exceptions=True
        )
        await self.signal({"t": "end"})

    async def _nat_and_send(self) -> None:
        await self.discover_nat()
        if self.keys is not None or self.sig is not None:
            await self.signal({"t": "nat", "nat": self.my_nat.to_wire() if self.my_nat else {}})
        self._on_nat()

    async def _add_local(self, cands: list[Candidate]) -> None:
        new = [c for c in cands if c not in self.local_cands]
        if not new:
            return
        self.local_cands.extend(new)
        if self.log.isEnabledFor(logging.DEBUG):
            self.log.debug("new local candidates: %s", ", ".join(_cand_text(c) for c in new))
        if self.keys is not None or self.sig is not None:
            await self.signal({"t": "cands", "cands": [c.to_wire() for c in new]})

    # step 3: the offer ----------------------------------------------------------------------

    async def prepare(self, wait: float | None = None) -> Message:
        """Bind, gather host candidates, then wait up to ``wait`` seconds (default
        ``config.gather_time``) for STUN, router and relay answers; return the offer."""
        await self.bind()
        self.gather_local_candidates()
        await self._extras_prepare()
        for t in self.cfg.transports:
            if isinstance(t, ByteTransport) and self.cfg.allows(t.method) and t.method not in self.transport_info:
                try:
                    info = await asyncio.wait_for(t.prepare(), 5.0)
                    if isinstance(info, dict):
                        info.setdefault("tcp_port", self.tcp_port)
                    self.transport_info[t.method] = info
                except Exception as e:
                    self.fail(t.method, f"prepare failed: {e}")
        if self._gather_task is None:
            self._gather_task = self.spawn(self._gather())
        w = self.cfg.gather_time if wait is None else wait
        if w > 0:
            try:
                await asyncio.wait_for(asyncio.shield(self._gather_task), w)
            except asyncio.TimeoutError:
                pass
        o = self.offer()
        self.log.debug(
            "offer ready after %.0f ms: %d candidates, NAT %s, fields %s",
            self._ms(),
            len(o["cands"]),
            self.my_nat.type if self.my_nat else "not known yet",
            ", ".join(sorted(k for k in o if k not in ("t", "v", "pub", "sid", "cands", "sig", "id"))),
        )
        return o

    def offer(self) -> Message:
        """This side's offer as it stands now (JSON-serializable)."""
        cfg = self.cfg
        o: Message = {
            "t": "hello",
            "v": PROTOCOL_VERSION,
            "pub": self.peer_id,
            "sid": self.sid,
            "host": socket.gethostname(),
            "cands": [c.to_wire() for c in self.local_cands],
            "ports": {
                "udp4": self.ep4.local_port if self.ep4 else 0,
                "udp6": self.ep6.local_port if self.ep6 else 0,
                "tcp": self.tcp_port,
                "tls": self.tls_port,
                "simopen": self.tcp_port,
            },
            "win": cfg.stream_window,
            "listen": cfg.tcp_listen,
            "tunnel": cfg.tunnel and cfg.allows("tunnel") and self.sig is not None,
            "caps": [m for m in METHOD_NAMES if cfg.allows(m)],
        }
        relays = [u for u in cfg.relay_list() if u.startswith("punchy://")]
        if relays:
            o["relays"] = relays
        if self.my_nat is not None:
            o["nat"] = self.my_nat.to_wire()
            o["predict"] = [list(x) for x in predict_ports(self.my_nat, cfg.predict_ports)]
        if self.cert is not None:
            o["tls_fp"] = self.cert.fingerprint
        if cfg.identity is not None:
            o["id"] = _b64(cfg.identity.public_key)
            o["sig"] = _b64(cfg.identity.sign(crypto.offer_signature_data(self.eph.public)))
        if self.transport_info:
            o["x"] = self.transport_info
        for ex in self.extras:
            contribute = getattr(ex, "offer_fields", None)
            if contribute is not None:
                o.update(contribute())
        return o

    # signaling / control channel -------------------------------------------------------------

    async def signal(self, msg: Message, via_signaling: bool = False) -> None:
        """Send a negotiation message: over signaling (signaling mode), else over the link's
        first working path (queued until one exists)."""
        if self.sig is not None:
            try:
                await self.sig.send(msg)
            except Exception:
                pass
            return
        if via_signaling:
            return
        if self.link is None:
            self._pre_ctrl.append(msg)
            return
        try:
            await self.link.send_control(msg)
        except Exception:
            pass

    async def recv_loop(self) -> None:
        """Read the signaling channel until the agent is cleaned up."""
        assert self.sig is not None
        while not self._cleaned:
            try:
                msg = await self.sig.recv()
            except asyncio.CancelledError:
                raise
            except Exception as e:
                if self.link is None or not self.link._ready.is_set():
                    self._set_fatal(SignalingError(f"signaling failed: {e}"))
                return
            if isinstance(msg, dict):
                self._dispatch_message(msg)

    def _dispatch_message(self, msg: Message) -> None:
        try:
            self._on_message(msg)
        except AuthError as e:
            self._set_fatal(e)
        except (ValueError, TypeError, KeyError):
            pass

    def _on_message(self, msg: Message) -> None:
        t = msg.get("t")
        if t == "hello":
            self.accept(msg)
            for m in self._early:
                self._on_message(m)
            self._early.clear()
            self.launch(self._wanted)
            return
        if self.keys is None:
            self._early.append(msg)
            return
        if t == "cands":
            for c in msg.get("cands") or []:
                self._add_remote(Candidate.from_wire(c))
        elif t == "nat":
            self.peer_nat = stun.NatInfo.from_wire(msg.get("nat"))
            self._on_nat()
        elif t == "confirm":
            want = hmac.new(self.keys.master, b"confirm" + self.keys.peer_public, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(str(msg.get("mac", "")), want):
                raise AuthError(
                    "the peer derived different keys: the pre-shared keys differ or someone is in the middle"
                )
        elif t == "rank":
            self._apply_rank(msg)
        elif t == "feat?":
            self._bg(self.signal({"t": "feat", "f": list(FEATURES)}))
        elif t == "feat":
            self.peer_features = {f for f in msg.get("f") or [] if isinstance(f, str)}
            self._feat_event.set()
        elif t == "spd_send":
            self._bg(self._on_spd_send(msg))
        elif t == "spd_err":
            if self.link is not None:
                self.link._speed_pull_failed(int(msg["tid"]), str(msg.get("e") or "failed on the peer"))
        elif t == "test_req":
            self._bg(self._on_test_req(msg))
        elif t == "prog":
            self._on_peer_progress(msg)
        elif t == "test_done":
            fut = self._req_waits.get(str(msg.get("id")))
            if fut is not None and not fut.done():
                fut.set_result(msg)
        elif isinstance(t, str) and t in self.signal_handlers:
            self.signal_handlers[t](msg)

    # step 4: accept the peer's offer -----------------------------------------------------------

    def accept(self, remote: Message) -> Session:
        """Verify the peer's offer, derive keys and create the session (no attempts yet)."""
        if self.keys is not None:
            assert self.link is not None
            return self.link
        cfg = self.cfg
        if remote.get("v") != PROTOCOL_VERSION:
            raise AuthError(f"peer speaks protocol version {remote.get('v')}, this side {PROTOCOL_VERSION}")
        pub = _unb64(remote.get("pub"))
        peer_ident: bytes | None = None
        if remote.get("id"):
            peer_ident = _unb64(remote["id"])
            if not crypto.verify(peer_ident, _unb64(remote.get("sig")), crypto.offer_signature_data(pub)):
                raise AuthError("the peer's identity signature is invalid")
        if cfg.expect_peer is not None and peer_ident != crypto.parse_key(cfg.expect_peer):
            raise AuthError("the peer's identity is not the expected one")
        try:
            keys = crypto.KeySchedule(self.eph, pub, cfg.psk, cfg.cipher)
        except ValueError as e:
            raise AuthError(f"bad peer key: {e}") from e
        self.keys = keys
        self.peer_offer = remote
        try:
            win = max(16384, int(remote.get("win") or cfg.stream_window))
        except (TypeError, ValueError):
            win = cfg.stream_window
        link = Session(keys, cfg, peer_identity=peer_ident, peer_window=win)
        link.log = log.get("session", self.sid[:6])
        self.log.info(
            "accepted the offer of peer %s: %d candidates, NAT %s, this side %s",
            str(remote.get("sid") or "?")[:6],
            len(remote.get("cands") or []),
            (remote.get("nat") or {}).get("type", "?") if isinstance(remote.get("nat"), dict) else "?",
            "controlling" if keys.controlling else "controlled",
        )
        link._report = self.report
        link._cleanups.append(self._cleanup)
        link.on_control = self._dispatch_message
        self.link = link
        self.mux = UdpMux(keys, link, cfg, self)
        mux = self.mux
        link._migrations = lambda: mux.migrations
        for ep in (self.ep4, self.ep6, *self.turns):
            if ep is not None:
                ep.handler = mux.on_packet
        self.peer_listen = bool(remote.get("listen", True))
        if remote.get("nat"):
            self.peer_nat = stun.NatInfo.from_wire(remote.get("nat"))
        if self.sig is not None:
            self.spawn(
                self.signal(
                    {
                        "t": "confirm",
                        "mac": hmac.new(keys.master, b"confirm" + keys.my_public, hashlib.sha256).hexdigest(),
                    }
                )
            )
        for msg in self._pre_ctrl:
            self.spawn(self.signal(msg))
        self._pre_ctrl.clear()
        waiters, self._keys_waiters = self._keys_waiters, []
        for w in waiters:
            w()
        for c in remote.get("cands") or []:
            cand = Candidate.from_wire(c)
            if cand is not None:
                self.remote_cands.add(cand)
                self.addr_methods.setdefault((cand.ip, cand.port, 0), self._method_for(cand))
        for c in self.local_cands:
            self.addr_methods.setdefault((c.ip, c.port, 0), f"{c.proto}-{c.type}")
        for ex in self.extras:
            try:
                ex.on_hello(remote)
            except Exception as e:
                self.fail(getattr(ex, "method", "extra"), str(e))
        self._changed.set()
        return link

    # step 5: launch attempts --------------------------------------------------------------------

    def _launchers(self) -> dict[str, Callable[[], Coroutine[Any, Any, Any]]]:
        return {
            "bcast": lambda: self._broadcast("bcast"),
            "dbcast": lambda: self._broadcast("dbcast"),
            "mcast4": lambda: self._multicast("mcast4"),
            "mcast6": lambda: self._multicast("mcast6"),
            "ssdp": lambda: self._search("ssdp"),
            "wsd": lambda: self._search("wsd"),
            "bonjour": self._bonjour,
            "mdnsname": lambda: self._by_name("mdnsname"),
            "llmnr": lambda: self._by_name("llmnr"),
            "netbios": lambda: self._by_name("netbios"),
            "tls": lambda: self._wrapped("tls", "raw", True),
            "https": lambda: self._wrapped("https", "http", True),
            "wss": lambda: self._wrapped("wss", "ws", True),
            "http": lambda: self._wrapped("http", "http", False),
            "ws": lambda: self._wrapped("ws", "ws", False),
            "tfo": lambda: self._wrapped("tfo", "tfo", False),
            "icmp": self._icmp,
            "relay": self._relays,
            "tunnel": self._tunnel,
        }

    def launch(self, methods: Iterable[str] | None = None) -> None:
        """Start the attempts of ``methods`` (default: every allowed method) at once."""
        if self.keys is None:
            raise ConnectError("accept the peer's offer first")
        names = [m for m in (methods if methods is not None else METHOD_NAMES) if self.cfg.allows(m)]
        new = [m for m in names if m not in self.active]
        if new:
            self.log.debug("racing %d methods: %s", len(new), ", ".join(new))
        if not self.active:
            # connect times count from the start of the race, not from building the offer
            self._t0p = time.perf_counter()
            self.t0 = self.loop.time()
        self.active.update(new)
        launchers = self._launchers()
        for m in new:
            if m in launchers and m not in self._started:
                self._started.add(m)
                delay = _TIER_DELAY.get(m, 0.0) if self.cfg.stagger else 0.0
                self.spawn(self._later(delay, launchers[m]) if delay else launchers[m]())
        for c in list(self.remote_cands):
            self._launch_cand(c)
        px: dict[str, Any] = {}
        if self.peer_offer and isinstance(self.peer_offer.get("x"), dict):
            px = self.peer_offer["x"]
        for t in self.cfg.transports:
            if isinstance(t, ByteTransport) and t.method in new and t.method in self.transport_info:
                self.spawn(self._transport(t, px.get(t.method)))
        for ex in self.extras:
            hook = getattr(ex, "on_launch", None)
            if hook is not None:
                hook(new)
        self._on_nat()
        if self._gather_task is None:
            self._gather_task = self.spawn(self._gather())

    async def _later(self, delay: float, fn: Callable[[], Coroutine[Any, Any, Any]]) -> None:
        """Start ``fn`` after ``delay``: heavy methods yield the first milliseconds to the cheap
        direct checks (happy eyeballs), and every method still runs."""
        await asyncio.sleep(delay)
        if not self.stopping:
            await fn()

    def _launch_cand(self, c: Candidate) -> None:
        if self.stopping:
            return
        method = self._method_for(c)
        fam = netinfo.family_of(c.ip)
        if c.proto == "udp":
            m_ok = method in self.active or (method == "udp-srflx" and "udp-hairpin" in self.active)
            if c.type == "relay":
                m_ok = bool({"turn-udp", "turn-tcp"} & self.active)
            ep = self.ep4 if fam == socket.AF_INET else self.ep6
            if not m_ok or ep is None or (c, method) in self._launched_cands:
                return
            self._launched_cands.add((c, method))
            if c.type == "ll":
                # every remote link-local address times every local interface: start these a
                # little later so the cheaper candidates get the first packets
                for scope in netinfo.link_local_scopes() or [0]:
                    self.spawn(
                        self._udp_checks(
                            ep, netinfo.sockaddr(c.ip, c.port, scope), method, delay=0.03 if self.cfg.stagger else 0.0
                        )
                    )
            else:
                self.spawn(self._udp_checks(ep, netinfo.sockaddr(c.ip, c.port), method))
            return
        if fam == socket.AF_INET6 and not (self.cfg.ipv6 and socket.has_ipv6):
            return
        if fam == socket.AF_INET and not self.cfg.ipv4:
            return
        if self.peer_listen and method in self.active and (c, method) not in self._launched_cands:
            self._launched_cands.add((c, method))
            self.spawn(self._tcp_connect(c, method))
        if fam == socket.AF_INET and (c.type in _PUBLIC_TCP or not self.peer_listen):
            for m in ("tcp-simopen", "tcp-lowttl"):
                if m in self.active and (c, m) not in self._launched_cands:
                    self._launched_cands.add((c, m))
                    self.spawn(self._simopen(c, m))

    def _add_remote(self, c: Candidate | None) -> None:
        if c is None or c in self.remote_cands:
            return
        self.remote_cands.add(c)
        self.addr_methods.setdefault((c.ip, c.port, 0), self._method_for(c))
        if self.active:
            self._launch_cand(c)

    async def try_method(self, method: str, timeout: float | None = None) -> MethodResult:
        """Run only ``method`` (plus whatever already runs) and wait for its result."""
        if method_info(method) is None:
            raise ValueError(f"unknown method {method!r}")
        if not self.cfg.allows(method):
            return self.results[method]
        self.launch([method])
        end = self.loop.time() + (timeout if timeout is not None else self.cfg.timeout)
        while self.results[method].status == "pending" and self.loop.time() < end:
            self._changed.clear()
            try:
                await asyncio.wait_for(self._changed.wait(), max(0.01, end - self.loop.time()))
            except asyncio.TimeoutError:
                break
        r = self.results[method]
        if r.status == "pending":
            if method in self.tried:
                r.status, r.detail = "failed", r.detail or "no answer within the timeout"
            else:
                r.status, r.detail = "skipped", r.detail or "not applicable (no candidate of this kind)"
        return r

    async def wait_link(self) -> Session:
        """Wait for the first working path; then ``config.grace`` more for a better one."""
        while True:
            if self._fatal is not None:
                raise self._fatal
            link = self.link
            if link is not None and link._ready.is_set():
                break
            self._changed.clear()
            await self._changed.wait()
        if self.cfg.grace > 0:
            await asyncio.sleep(self.cfg.grace)
        if self._fatal is not None:
            raise self._fatal
        if link.closed:
            raise ConnectError("the link closed while connecting: " + link.close_reason, self.report())
        return link

    async def race(self, methods: Iterable[str] | None = None) -> Session:
        """Launch ``methods`` (default all) and return the session at the first working path."""
        self.launch(methods)
        try:
            link = await asyncio.wait_for(self.wait_link(), self.cfg.timeout)
        except asyncio.TimeoutError:
            self.log.info("race failed: %s", self._why())
            await self.abort()
            raise ConnectError(self._why(), self.report()) from None
        except BaseException:
            await self.abort()
            raise
        p = link._rpath
        if p is not None and self.log.isEnabledFor(logging.INFO):
            first = min(
                (r for r in self.results.values() if r.ok and r.ms is not None), key=lambda r: r.ms or 0.0, default=None
            )
            self.log.info(
                "first path: %s after %.1f ms; now on %s (%s); connect returns after %.1f ms",
                first.name if first else p.method,
                (first.ms or 0.0) if first else self._ms(),
                p.method,
                p.remote_text(),
                self._ms(),
            )
        return link

    def _why(self) -> str:
        if self.keys is None:
            return f"no answer from the peer within {self.cfg.timeout:g} s"
        tried = [r for r in self.report() if r.status == "failed"]
        names = ", ".join(r.name for r in tried[:8]) or "none applicable"
        return f"no path to the peer within {self.cfg.timeout:g} s (tried: {names})"

    # step 6: speed test and selection -----------------------------------------------------------

    def best_paths(self, methods: Iterable[str] | None = None) -> list[Path]:
        """The lowest-RTT live path of each method that worked (optionally only ``methods``)."""
        if self.link is None:
            return []
        want = set(methods) if methods is not None else None
        by: dict[str, Path] = {}
        for p in self.link.path_objects():
            if want is not None and p.method not in want:
                continue
            q = by.get(p.method)
            if q is None or self.link._rtt(p) < self.link._rtt(q):
                by[p.method] = p
        return list(by.values())

    def match_path(self, method: str) -> Path | None:
        """This side's live path for a method name the peer used: the lowest-RTT path of that
        method, else of the same transport kind."""
        link = self.link
        if link is None:
            return None
        live = link.path_objects()
        cands = [p for p in live if p.method == method]
        if not cands:
            info = method_info(method)
            kind = info.transport if info else ""
            cands = [p for p in live if p.kind == kind]
        return min(cands, key=link._rtt) if cands else None

    # speed test progress ------------------------------------------------------------------------

    def add_progress_listener(self, fn: Callable[[SpeedProgress], Any]) -> None:
        """Call ``fn(event)`` with every :class:`~punchy.session.SpeedProgress` of the speed
        tests this side runs or (from a peer that forwards them) watches. Added while a test
        is running, ``fn`` first gets each method's events so far (its ``start`` and its
        latest event)."""
        self._progress_listeners.append(fn)
        if self._test_running():
            for ev in self._progress_replay():
                self._call_progress(fn, ev)

    def remove_progress_listener(self, fn: Callable[[SpeedProgress], Any]) -> None:
        with contextlib.suppress(ValueError):
            self._progress_listeners.remove(fn)

    def _test_running(self) -> bool:
        return any(t is not None and not t.done() for t in (self._round, self._request))

    def _progress_reset(self) -> None:
        self._progress_state.clear()
        self._progress_last.clear()
        self._progress_fwd_last.clear()

    def _progress_replay(self) -> list[SpeedProgress]:
        out: list[SpeedProgress] = []
        for evs in self._progress_state.values():
            out.extend(evs)
        return out

    def _call_progress(self, fn: Callable[[SpeedProgress], Any], ev: SpeedProgress) -> None:
        try:
            fn(ev)
        except Exception:
            self.log.exception("speed test progress callback failed")

    def _progress_due(self, method: str) -> bool:
        return self.loop.time() - self._progress_last.get(method, 0.0) >= PROGRESS_INTERVAL

    def _progress(self, ev: SpeedProgress, extra: Callable[[SpeedProgress], Any] | None = None) -> None:
        """Record ``ev``, throttle ``progress`` events, then hand it to the listeners (and to
        the peer while it watches)."""
        m = ev.method
        if ev.kind == "progress" and 0 < ev.bytes_done < ev.bytes_total:
            if not self._progress_due(m):
                return
            self._progress_last[m] = self.loop.time()
        if ev.kind == "start":
            self._progress_state[m] = [ev]
        else:
            evs = self._progress_state.setdefault(m, [])
            self._progress_state[m] = [*evs[:1], ev] if evs and evs[0].kind == "start" else [ev]
        if extra is not None:
            self._call_progress(extra, ev)
        for fn in list(self._progress_listeners):
            self._call_progress(fn, ev)
        if self._peer_watching > 0 and not ev.remote:
            self._forward_progress(ev)

    def _forward_progress(self, ev: SpeedProgress) -> None:
        if ev.kind == "progress" and 0 < ev.bytes_done < ev.bytes_total:
            now = self.loop.time()
            if now - self._progress_fwd_last.get(ev.method, 0.0) < PROGRESS_FORWARD_INTERVAL:
                return
            self._progress_fwd_last[ev.method] = now
        msg: Message = {"t": "prog", "m": ev.method, "k": ev.kind, "d": ev.direction}
        msg.update(b=ev.bytes_done, n=ev.bytes_total, l=ev.latency_ms, u=ev.up_mbps, w=ev.down_mbps)
        msg.update(tp=ev.throughput_mbps, e=ev.error)
        self._bg(self.signal(msg))

    def _on_peer_progress(self, msg: Message) -> None:
        # the peer's up is this side's down
        try:
            kind = str(msg["k"])
            if kind not in ("start", "progress", "done"):
                return
            ev = SpeedProgress(
                str(msg["m"]),
                kind,
                {"up": "down", "down": "up"}.get(str(msg.get("d")), "down"),
                max(0, int(msg.get("b") or 0)),
                max(0, int(msg.get("n") or 0)),
                _num(msg.get("l")),
                _num(msg.get("w")),
                _num(msg.get("u")),
                _num(msg.get("tp")),
                str(msg.get("e") or ""),
                remote=True,
            )
        except (KeyError, TypeError, ValueError):
            return
        self._progress(ev)

    def _bg(self, coro: Coroutine[Any, Any, Any]) -> None:
        # kept apart from self.tasks: those are cancelled when the attempt phase ends
        t = self.loop.create_task(coro)
        self._test_tasks.add(t)
        t.add_done_callback(self._test_tasks.discard)

    async def peer_supports(self, feature: str, timeout: float | None = None) -> bool:
        """True when the peer understands ``feature`` (see :data:`FEATURES`). Asks once and
        waits up to ``timeout`` (default :data:`FEATURE_TIMEOUT`); a peer that never answers
        is an older punchy and supports nothing."""
        if self.peer_features is None:
            if not self._feat_asked:
                self._feat_asked = True
                await self.signal({"t": "feat?"})
            try:
                await asyncio.wait_for(self._feat_event.wait(), FEATURE_TIMEOUT if timeout is None else timeout)
            except asyncio.TimeoutError:
                if self.peer_features is None:
                    self.log.info("the peer did not list its features: an older punchy, one-direction speed tests")
                    self.peer_features = set()
        return feature in (self.peer_features or ())

    async def speed_test_all(
        self,
        paths: list[Path] | None = None,
        nbytes: int | None = None,
        on_progress: Callable[[SpeedProgress], Any] | None = None,
    ) -> list[tuple[Path, SpeedResult]]:
        """Speed test every method's best path, ``config.speed_parallel`` methods at a time.

        Each method is measured in both directions, one after the other (never both at
        once): this side sends ``nbytes`` (default ``config.speed_bytes``), then the peer
        sends as much back. ``throughput_mbps`` is the slower of the two. A peer that does not
        understand the request (an older punchy) gets the old one-direction test.

        Each method's :class:`~punchy.session.SpeedProgress` events (``start``, throttled
        ``progress``, ``done``) go to ``on_progress`` and to the listeners added with
        :meth:`add_progress_listener`.
        """
        link = self.link
        if link is None:
            return []
        ps = paths if paths is not None else self.best_paths()
        n = nbytes if nbytes is not None else self.cfg.speed_bytes
        sem = asyncio.Semaphore(max(1, self.cfg.speed_parallel))
        both = bool(ps) and await self.peer_supports("rtest")

        def emit(ev: SpeedProgress) -> None:
            self._progress(ev, on_progress)

        async def one(p: Path) -> tuple[Path, SpeedResult]:
            async with sem:
                m = p.method
                emit(SpeedProgress(m, "start", "up", 0, n))
                r = await link.speed_test(p, n, progress=emit)
                if both and r.ok:
                    lat, up = r.latency_ms, r.up_mbps
                    emit(SpeedProgress(m, "progress", "up", n, n, latency_ms=lat, up_mbps=up))

                    def got(b: int) -> None:
                        # called per received frame: skip building events that would be throttled
                        if 0 < b < n and not self._progress_due(m):
                            return
                        emit(SpeedProgress(m, "progress", "down", b, n, latency_ms=lat, up_mbps=up))

                    got(0)
                    down, err = await self._reverse_test(p, n, progress=got)
                    r.down_mbps = down
                    if down is None:
                        r.throughput_mbps = None
                        r.error = f"peer to this side: {err}"
                    else:
                        r.throughput_mbps = min(r.up_mbps or 0.0, down)
                emit(
                    SpeedProgress(
                        m,
                        "done",
                        "down" if r.down_mbps is not None else "up",
                        n if r.ok else 0,
                        n,
                        r.latency_ms,
                        r.up_mbps,
                        r.down_mbps,
                        r.throughput_mbps,
                        r.error,
                    )
                )
            self.speed[p.method] = r
            if self.log.isEnabledFor(logging.DEBUG):
                self.log.debug(
                    "speed %s: %s Mbit/s (up %s, down %s), latency %s ms%s",
                    p.method,
                    _mbps(r.throughput_mbps),
                    _mbps(r.up_mbps),
                    _mbps(r.down_mbps),
                    f"{r.latency_ms:.2f}" if r.latency_ms is not None else "?",
                    f" ({r.error})" if r.error else "",
                )
            mr = self.results.get(p.method)
            if mr is not None:
                mr.latency_ms = r.latency_ms
                mr.throughput_mbps = r.throughput_mbps
            return p, r

        return list(await asyncio.gather(*(one(p) for p in ps)))

    async def _reverse_test(
        self, p: Path, nbytes: int, timeout: float = 15.0, progress: Callable[[int], None] | None = None
    ) -> tuple[float | None, str]:
        """Have the peer send ``nbytes`` on ``p``'s method and measure what arrives here."""
        link = self.link
        if link is None:
            return None, "no link"

        async def ask(tid: int) -> None:
            await self.signal({"t": "spd_send", "tid": tid, "m": p.method, "n": nbytes})

        try:
            got, span = await link.speed_pull(ask, timeout, progress)
        except (asyncio.TimeoutError, OSError, LinkClosed) as e:
            return None, str(e) or type(e).__name__
        return got * 8 / max(span, 1e-4) / 1e6, ""

    async def _on_spd_send(self, msg: Message) -> None:
        link = self.link
        try:
            tid = int(msg["tid"])
            n = max(0, min(int(msg.get("n") or self.cfg.speed_bytes), 1 << 30))
        except (KeyError, TypeError, ValueError):
            return
        p = self.match_path(str(msg.get("m")))
        if link is None or p is None:
            await self.signal({"t": "spd_err", "tid": tid, "e": f"no live {msg.get('m')} path on the peer"})
            return
        try:
            await link.speed_push(p, n, tid)
        except (asyncio.TimeoutError, OSError, LinkClosed) as e:
            await self.signal({"t": "spd_err", "tid": tid, "e": str(e) or type(e).__name__})

    async def test_round(
        self, methods: Iterable[str] | None = None, nbytes: int | None = None, settle: float = 0.0
    ) -> list[tuple[Path, SpeedResult]]:
        """Measure, rank and move to the fastest (:meth:`speed_test_all` plus
        :meth:`select_fastest`). While a round runs, further calls wait for it and get its
        result instead of starting another, whatever ``methods`` they ask for. A new round
        first waits ``settle`` seconds, so paths still coming up can take part."""
        if self._round is None or self._round.done():
            want = list(methods) if methods is not None else None
            self._round = self.loop.create_task(self._run_round(want, nbytes, settle))
        return await asyncio.shield(self._round)

    async def _run_round(
        self, methods: list[str] | None, nbytes: int | None, settle: float = 0.0
    ) -> list[tuple[Path, SpeedResult]]:
        self._progress_reset()
        if settle > 0:
            await asyncio.sleep(settle)
        res = await self.speed_test_all(self.best_paths(methods), nbytes)
        return await self.select_fastest(res)

    async def _on_test_req(self, msg: Message) -> None:
        rid = str(msg.get("id"))
        watch = bool(msg.get("prog"))
        try:
            if self.keys is None or not self.keys.controlling:
                raise PunchyError("the peer is not the controlling side")
            raw = msg.get("methods")
            methods = [m for m in raw if isinstance(m, str)] if isinstance(raw, list) else None
            nb = msg.get("nbytes")
            nbytes = max(1, min(int(nb), 1 << 30)) if nb is not None else None
            self.log.debug("speed test requested by the peer")
            settle = 0.5 if methods is None and not self.stopping else 0.0
            if watch:
                self._peer_watching += 1
            try:
                joining = self._round is not None and not self._round.done()
                task = self.test_round(methods, nbytes, settle)
                if watch and joining:
                    for ev in self._progress_replay():
                        self._forward_progress(ev)
                ranked = await task
            finally:
                if watch:
                    self._peer_watching -= 1
        except Exception as e:
            await self.signal({"t": "test_done", "id": rid, "err": str(e) or type(e).__name__})
            return
        rows = [[p.method, r.latency_ms, r.throughput_mbps, r.up_mbps, r.down_mbps, r.error] for p, r in ranked]
        await self.signal({"t": "test_done", "id": rid, "rows": rows})

    async def request_round(
        self, methods: Iterable[str] | None = None, nbytes: int | None = None, timeout: float | None = None
    ) -> list[tuple[str, SpeedResult]] | None:
        """Ask the controlling peer to run :meth:`test_round` and wait for its result.

        Returns ``(method, result)`` rows in the peer's ranked order, with up and down seen
        from this side. The ranking itself arrives just before, so both sides then agree.
        Returns None when the peer is an older punchy that does not take requests. While a
        request is out, further calls wait for it. ``timeout`` defaults to a bound that grows
        with the number of methods; past it, :class:`PunchyError` is raised.
        """
        if not await self.peer_supports("treq"):
            return None
        if self._request is None or self._request.done():
            want = list(methods) if methods is not None else None
            self._request = self.loop.create_task(self._do_request(want, nbytes, timeout))
        return await asyncio.shield(self._request)

    async def _do_request(
        self, methods: list[str] | None, nbytes: int | None, timeout: float | None
    ) -> list[tuple[str, SpeedResult]]:
        if timeout is None:
            count = len(self.best_paths(methods)) or 1
            per = 2 * 15.0 + 10.0  # both directions plus the pings, at their worst
            timeout = 30.0 + per * -(-count // max(1, self.cfg.speed_parallel))
        rid = os.urandom(8).hex()
        fut: asyncio.Future[Message] = self.loop.create_future()
        self._req_waits[rid] = fut
        self._progress_reset()
        try:
            req: Message = {"t": "test_req", "id": rid, "methods": methods, "nbytes": nbytes}
            if self._progress_listeners and await self.peer_supports("prog"):
                req["prog"] = True  # an older controlling side ignores it
            await self.signal(req)
            try:
                msg = await asyncio.wait_for(fut, timeout)
            except asyncio.TimeoutError:
                raise PunchyError(f"the controlling peer sent no speed test result within {timeout:g} s") from None
        finally:
            self._req_waits.pop(rid, None)
        if msg.get("err"):
            raise PunchyError(f"the controlling peer's speed test failed: {msg['err']}")
        out: list[tuple[str, SpeedResult]] = []
        for row in msg.get("rows") or []:
            try:
                m, lat, tp, up, down, err = row
                out.append(
                    (
                        str(m),
                        SpeedResult(
                            str(m), _num(lat), _num(tp), error=str(err or ""), up_mbps=_num(down), down_mbps=_num(up)
                        ),
                    )
                )
            except (TypeError, ValueError):
                continue
        return out

    async def select_fastest(
        self, results: list[tuple[Path, SpeedResult]] | None = None
    ) -> list[tuple[Path, SpeedResult]]:
        """Rank measured paths and move the link to the fastest (when it beats the current one
        by ``config.switch_margin``). Tells the peer, so both sides send on the same path."""
        link = self.link
        if link is None:
            return []
        res = results if results is not None else await self.speed_test_all()
        ranked = rank_paths(res, self.cfg.switch_margin)
        good = [p for p, r in ranked if r.ok]
        if not good:
            return ranked
        cur = link._rpath
        cur_r = next((r for p, r in ranked if p is cur), None)
        best_r = ranked[0][1]
        margin = 1 + self.cfg.switch_margin
        if self.log.isEnabledFor(logging.DEBUG):
            self.log.debug(
                "ranking: %s",
                "; ".join(
                    f"{i}. {p.method} {r.throughput_mbps or 0:.1f} Mbit/s {r.latency_ms or 0:.2f} ms"
                    for i, (p, r) in enumerate(ranked[:5], 1)
                ),
            )
        if (
            cur is None
            or cur_r is None
            or not cur_r.ok
            or cur is good[0]
            or (best_r.throughput_mbps or 0) > (cur_r.throughput_mbps or 0) * margin
        ):
            if cur is not good[0] and self.log.isEnabledFor(logging.INFO):
                self.log.info(
                    "moving to %s (%.1f Mbit/s; current %s %s Mbit/s, margin %.0f%%)",
                    good[0].method,
                    best_r.throughput_mbps or 0,
                    cur.method if cur else "none",
                    f"{cur_r.throughput_mbps:.1f}" if cur_r and cur_r.throughput_mbps is not None else "?",
                    self.cfg.switch_margin * 100,
                )
            link.set_ranking(good)
        else:
            self.log.info(
                "keeping %s: %s is not %.0f%% faster (%.1f vs %.1f Mbit/s)",
                cur.method,
                good[0].method,
                self.cfg.switch_margin * 100,
                best_r.throughput_mbps or 0,
                cur_r.throughput_mbps or 0,
            )
            link.set_ranking([cur, *[p for p in good if p is not cur]])
        # [latency, throughput, up, down], up and down as seen from this side; older punchy
        # reads only the first two
        speeds = {p.method: [r.latency_ms, r.throughput_mbps, r.up_mbps, r.down_mbps] for p, r in ranked}
        await self.signal({"t": "rank", "order": [p.method for p in link._ranked], "speed": speeds})
        return ranked

    def _apply_rank(self, msg: Message) -> None:
        link = self.link
        if link is None:
            return
        order = [m for m in msg.get("order") or [] if isinstance(m, str)]
        raw = msg.get("speed")
        speeds: dict[str, Any] = raw if isinstance(raw, dict) else {}
        for m, v in speeds.items():
            try:
                lat, tp = _num(v[0]), _num(v[1])
                # the peer's up is this side's down
                up, down = (_num(v[3]), _num(v[2])) if len(v) >= 4 else (None, tp)
            except (TypeError, ValueError, IndexError):
                continue
            self.speed[m] = SpeedResult(
                m, lat, tp, error="" if tp is not None else "failed on the peer's test", up_mbps=up, down_mbps=down
            )
            mr = self.results.get(m)
            if mr is not None:
                mr.latency_ms, mr.throughput_mbps = lat, tp
        ranked: list[Path] = []
        live = link.path_objects()
        for m in order:
            cands = [p for p in live if p.method == m and p not in ranked]
            if not cands:
                info = method_info(m)
                kind = info.transport if info else ""
                cands = [p for p in live if p.kind == kind and p not in ranked]
            if cands:
                ranked.append(min(cands, key=link._rtt))
        if ranked:
            link.set_ranking(ranked)

    # lifecycle after the race ---------------------------------------------------------------

    async def linger(self) -> None:
        """Keep checking for ``config.upgrade_time``, then stop attempts (paths stay)."""
        link = self.link
        if link is None:
            return
        try:
            await asyncio.wait_for(link.wait_closed(), max(0.0, self.cfg.upgrade_time))
        except asyncio.TimeoutError:
            pass
        await self.stop()

    async def stop(self) -> None:
        """End the attempt phase: stop checks, listeners and responders; keep live paths."""
        if self.stopping:
            return
        self.stopping = True
        tp = self.tunnel_path
        if tp is not None and not tp.dead and self.link is not None and not self.link.closed:
            if any(not p.dead and not p.is_tunnel for p in self.link._paths):
                tp.close("a direct path is up")
        keep_reading = tp is not None and not tp.dead
        if self._recv_task is not None and not keep_reading:
            self._recv_task.cancel()
        me = asyncio.current_task()
        for t in list(self.tasks):
            if t is not me:
                t.cancel()
        for r in self.responders:
            r.close()
        self.responders.clear()
        if self.bonjour is not None:
            await self.bonjour.close()
            self.bonjour = None
        live_eps = set()
        if self.mux is not None:
            self.mux.txns.clear()
            for p in self.mux.by_addr.values():
                if p.validated and not p.dead:
                    live_eps.add(id(p.ep))
        for ep in self.extra_eps:
            if id(ep) not in live_eps:
                ep.close()
        self._finalize()
        for ex in self.extras:
            stop = getattr(ex, "stop_attempts", None)
            if stop is not None:
                try:
                    stop()
                except Exception:
                    pass

    def restart_attempts(self, methods: Iterable[str] | None = None) -> None:
        """Run the attempts again (recovery, periodic re-test). Dead paths are forgotten so
        their addresses can be verified afresh; live paths stay."""
        if self._cleaned or self.keys is None:
            return
        self.log.debug("re-racing %s", ", ".join(methods) if methods is not None else "every method")
        if self.mux is not None:
            for k, p in list(self.mux.by_addr.items()):
                if p.dead or not p.validated:
                    del self.mux.by_addr[k]
            # receive states of dead paths stay: late packets on their ids must keep landing on
            # the dead path (and be dropped) instead of matching a new path by address
        self.stopping = False
        self.t0 = self.loop.time()
        self._t0p = time.perf_counter()
        want = set(methods) if methods is not None else None
        self._launched_cands = {x for x in self._launched_cands if want is not None and x[1] not in want}
        self._started = {m for m in self._started if want is not None and m not in want}
        self._done = {m for m in self._done if want is not None and m not in want}
        self.active = {m for m in self.active if want is not None and m not in want}
        for name, r in self.results.items():
            if (
                (want is None or name in want)
                and r.status in ("failed", "skipped")
                and not r.detail.startswith(("disabled", "off"))
            ):
                r.status, r.detail = "pending", ""
        self.launch(methods)

    async def _cleanup(self) -> None:
        if self._cleaned:
            return
        self._cleaned = True
        await self.stop()
        for task in list(self._test_tasks):
            task.cancel()
        for fut in self._req_waits.values():
            if not fut.done():
                fut.cancel()
        if self._recv_task is not None:
            self._recv_task.cancel()
        for srv in self.tcp_servers:
            srv.close()
        self.tcp_servers.clear()
        for sk in self.tcp_socks:
            sk.close()
        self.tcp_socks.clear()
        if self.mux is not None:
            self.mux.close()
        for ep in (self.ep4, self.ep6, *self.extra_eps, *self.turns):
            if ep is not None:
                ep.close()
        for ex in self.extras:
            try:
                r = ex.close()
                if asyncio.iscoroutine(r):
                    await asyncio.wait_for(r, 3.0)
            except Exception:
                pass
        for t in self.cfg.transports:
            if isinstance(t, ByteTransport):
                try:
                    await asyncio.wait_for(t.close(), 3.0)
                except Exception:
                    pass
        maps, self.mappings = self.mappings, []
        if maps:
            await asyncio.gather(*(m.release(self.cfg.pmp_port) for m in maps), return_exceptions=True)

    async def abort(self) -> None:
        """Give up: close the session if any and release every resource."""
        if self.link is not None and not self.link.closed:
            self.link._shutdown("connect failed")
        await self._cleanup()
        self._finalize()

    # inbound TCP ------------------------------------------------------------------------------

    def _keys_fn(self) -> crypto.KeySchedule | None:
        return self.keys

    def _wait_keys(self, fn: Callable[[], None]) -> None:
        if self.keys is not None:
            fn()
        else:
            self._keys_waiters.append(fn)

    def _make_path(self, method: str) -> TcpPath:
        return TcpPath(self.proxy, method, self._keys_fn, self._wait_keys)

    def _on_inbound(self, path: TcpPath, method: str) -> None:
        self.spawn(self._inbound_ready(path, method))

    async def _inbound_ready(self, p: TcpPath, method: str) -> None:
        r = await p.ready
        if r is None:
            return
        if self.cfg.allows(method):
            self.ok(method, None, f"from {fmt_addr(p.remote)}")
        self._add_path(p)

    # UDP checks --------------------------------------------------------------------------------

    def method_for_addr(self, k: tuple[str, int, int]) -> str | None:
        return self.addr_methods.get(k) or self.addr_methods.get((k[0], k[1], 0))

    def _method_for(self, c: Candidate) -> str:
        t = c.type
        if t == "srflx":
            if c.proto == "udp":
                return "udp-hairpin" if self.my_public_ip and c.ip == self.my_public_ip else "udp-srflx"
            return "tcp-pp"
        if t == "pp":
            return "tcp-hairpin" if self.my_public_ip and c.ip == self.my_public_ip else "tcp-pp"
        if t == "relay":
            return "turn-udp"
        if t in ("host", "ll", "ipv6", "public", "overlay", "teredo", "upnp", "natpmp", "pcp"):
            return f"{c.proto}-{t}"
        return f"{c.proto}-host"

    async def _udp_checks(self, ep: UdpEndpoint, addr: Any, method: str, delay: float = 0.0) -> None:
        mux = self.mux
        assert mux is not None
        if delay:
            await asyncio.sleep(delay)
        path = mux.path_for(ep, addr, method)
        self.attempted(method)
        for tep in self.turns:
            tep.permit(addr)
        i = 0
        while not self.stopping and not path.validated and not path.dead and self._window_left() > 0:
            mux.send_check(path, method)
            wait = _SCHEDULE[i] if i < len(_SCHEDULE) else 1.0
            i += 1
            if i > 3 and self.link is not None and self.link._ready.is_set():
                # a path exists: the rest are alternates, no need to hurry them
                wait = max(wait, 0.3)
            await asyncio.sleep(wait or 0.025)
        if not path.validated:
            self.fail(method, f"no answer from {fmt_addr(addr)}")

    def on_inbound_check(self, path: UdpPath) -> None:
        if path.validated or self.mux is None or self.stopping:
            return
        label = path.ep.label
        method = path.method_hint or (label if label.startswith("turn") else "udp-prflx")
        if not self.cfg.allows(method):
            # the peer already reached us with a method it was allowed to use: answer anyway
            method = "udp-prflx"
        self.mux.send_check(path, method)

    def on_check_ack(self, path: UdpPath, method: str, rtt: float, observed: tuple[str, int] | None) -> None:
        if path.ep.label.startswith("turn"):
            method = path.ep.label
        elif method == "udp-srflx" and self.my_public_ip and path.remote[0] == self.my_public_ip:
            method = "udp-hairpin"
        if not self.cfg.allows(method) and method != "udp-prflx":
            return
        first = not path.validated
        path._rtt_sample(rtt)
        self.ok(method, rtt, f"{fmt_addr(path.remote)} via {path.ep.label or 'udp'}")
        self._done.add(method)
        if observed:
            self._on_observed(path, observed)
        if first:
            path.validated = True
            path.method = method
            self._add_path(path)
            sizes = self._probe_sizes(path)
            if sizes:
                self.spawn(path.probe_size(sizes))
            for ex in self.extras:
                hook = getattr(ex, "on_udp_path", None)
                if hook is not None:
                    try:
                        hook(path)
                    except Exception as e:
                        self.fail(getattr(ex, "method", "extra"), str(e))

    def on_peer_validated(self, path: UdpPath) -> None:
        """The peer sends data on ``path``: adopt it even though our own checks got no answer."""
        if path.validated or path.dead or self.link is None:
            return
        method = path.method_hint if path.method_hint and self.cfg.allows(path.method_hint) else "udp-prflx"
        path.validated = True
        path.method = method
        self.ok(method, None, f"{fmt_addr(path.remote)} (verified by the peer's traffic)")
        self._add_path(path)

    def _probe_sizes(self, path: UdpPath) -> tuple[int, ...]:
        """Packet sizes worth probing on ``path``: big on loopback, a full Ethernet payload on
        a LAN, nothing across the Internet (1200 bytes stays)."""
        if not self.cfg.mtu_probe or path.ep.label.startswith("turn"):
            return ()
        ip = str(path.remote[0]).split("%")[0]
        kind = netinfo.addr_type(ip)
        v6 = ":" in ip
        if kind == "loopback":
            return (8192, 16384, 32768, 60000)
        if kind in ("host", "ll") and path.method in (
            "udp-host",
            "udp-ll",
            "udp-ipv6",
            "bcast",
            "dbcast",
            "mcast4",
            "mcast6",
            "udp-prflx",
        ):
            return (1452 if v6 else 1472,)
        return ()

    def _on_observed(self, path: UdpPath, observed: tuple[str, int]) -> None:
        """The peer saw our packet come from ``observed``: if that is not one of our own
        addresses it is our public mapping, learned without STUN."""
        if observed in self.observed:
            return
        self.observed.append(observed)
        if path.ep is not self.ep4 or ":" in observed[0]:
            return
        local = {c.ip for c in self.local_cands if c.type in ("host", "ll", "ipv6", "public", "overlay", "teredo")}
        if observed[0] in local:
            return
        if self.my_public_ip is None:
            self.my_public_ip = observed[0]
        new = [Candidate("udp", observed[0], observed[1], "srflx")]
        if self.tcp_port:
            new.append(Candidate("tcp", observed[0], self.tcp_port, "pp"))
        self.spawn(self._add_local(new))
        if self.my_nat is None or self.my_nat.type in ("unknown", "blocked"):
            ports = sorted({p for ip, p in self.observed if ip == observed[0]})
            nat = stun.NatInfo(type="unknown", mapped=observed, detail="learned from the peer")
            if len(ports) >= 2:
                nat.type, nat.mapped_b, nat.delta = "symmetric", (observed[0], ports[-1]), ports[-1] - ports[-2]
            self.my_nat = nat
            self.spawn(self.signal({"t": "nat", "nat": nat.to_wire()}))

    def _add_path(self, path: Path) -> None:
        if self.link is None:
            return
        path.link = self.link
        self.log.debug("path up: %s %s -> %s", path.method, path.local_text(), path.remote_text())
        self.link.add_path(path)
        self._changed.set()

    # TCP ---------------------------------------------------------------------------------------

    async def _tcp_dial(self, addr: Any, method: str, timeout: float, bind_port: int = 0, ttl: int = 0) -> TcpPath:
        fam = netinfo.family_of(str(addr[0]))
        sock = socket.socket(fam, socket.SOCK_STREAM)
        sock.setblocking(False)
        try:
            if bind_port:
                _reuse(sock)
                if fam == socket.AF_INET6:
                    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                sock.bind(("::" if fam == socket.AF_INET6 else "0.0.0.0", bind_port))
            if ttl:
                _set_ttl(sock, fam, ttl)
            task = self.loop.create_task(self.loop.sock_connect(sock, addr))
            try:
                if ttl:
                    await asyncio.wait({task}, timeout=0.25)
                    _set_ttl(sock, fam, 64)
                await asyncio.wait_for(task, timeout)
            except BaseException:
                task.cancel()
                raise
        except BaseException:
            sock.close()
            raise
        _, path = await self.loop.create_connection(lambda: self._make_path(method), sock=sock)
        r = await asyncio.wait_for(path.ready, 5.0)
        if r is None:
            path.close()
            raise OSError(path.fail_reason or "handshake failed")
        return path

    async def _tcp_connect(self, c: Candidate, method: str) -> None:
        self.attempted(method)
        retry = c.type not in ("host", "ll", "ipv6", "overlay")
        scopes = (netinfo.link_local_scopes() or [0]) if c.type == "ll" else [0]
        last = ""
        while not self.stopping:
            for scope in scopes:
                try:
                    path = await self._tcp_dial(netinfo.sockaddr(c.ip, c.port, scope), method, 3.0)
                except (OSError, asyncio.TimeoutError) as e:
                    last = str(e) or type(e).__name__
                    continue
                self.ok(method, path.rtt, f"to {fmt_addr(path.remote)}")
                self._add_path(path)
                return
            if not retry or self._window_left() <= 0:
                break
            await asyncio.sleep(1.0)
        self.fail(method, f"{c}: {last}")

    async def _simopen(self, c: Candidate, method: str) -> None:
        if not self.tcp_port:
            return
        self.attempted(method)
        low = method == "tcp-lowttl"
        last = ""
        end = self.loop.time() + min(self._window_left(), self.cfg.timeout)
        while not self.stopping and method not in self._done and self.loop.time() < end:
            try:
                path = await self._tcp_dial(
                    (c.ip, c.port),
                    method,
                    3.75 if low else 2.5,
                    bind_port=self.tcp_port,
                    ttl=self.cfg.low_ttl if low else 0,
                )
            except (OSError, asyncio.TimeoutError) as e:
                last = str(e) or type(e).__name__
                await asyncio.sleep(random.uniform(0.05, 0.3))
                continue
            self._done.add(method)
            self.ok(method, path.rtt, f"to {fmt_addr(path.remote)}")
            self._add_path(path)
            return
        if method not in self._done:
            self.fail(method, f"{c}: {last or 'no simultaneous open'}")

    def _peer_ips(self, families: tuple[int, ...] = (socket.AF_INET,)) -> list[str]:
        out: list[str] = []
        for c in sorted(self.remote_cands, key=lambda c: c.order):
            if c.type in _HOSTISH and netinfo.family_of(c.ip) in families and c.ip not in out:
                out.append(c.ip)
        return out

    async def _dial_any(
        self, method: str, targets: list[tuple[str, int]], wrapper: str = "raw", tls: bool = False
    ) -> None:
        """Dial each target with ``wrapper``; every authenticated path joins the link."""
        self.attempted(method)
        if not targets:
            self.fail(method, "no address to try")
            return
        ctx = client_context() if tls else None
        pin = str((self.peer_offer or {}).get("tls_fp") or "")
        if tls and not pin:
            self.fail(method, "the peer offered no TLS certificate")
            return
        last = ""

        async def one(t: tuple[str, int]) -> TcpPath | None:
            nonlocal last
            try:
                path = await wrappers.dial(netinfo.sockaddr(t[0], t[1]), wrapper, self._make_path, method, tls=ctx)
                r = await asyncio.wait_for(path.ready, 5.0)
                if r is None:
                    raise OSError(path.fail_reason or "handshake failed")
                if tls and not pin_ok(path.tls_transport or path.transport, pin):
                    path.close("certificate pin mismatch")
                    raise OSError("certificate pin mismatch")
                return path
            except (OSError, asyncio.TimeoutError, ValueError) as e:
                last = f"{fmt_addr(t)}: {e or type(e).__name__}"
                return None

        winner: TcpPath | None = None
        for fut in asyncio.as_completed([one(t) for t in targets]):
            path = await fut
            if path is None:
                continue
            if winner is None:
                winner = path
                self.ok(method, path.rtt, f"to {fmt_addr(path.remote)}")
            self._add_path(path)
        if winner is None:
            self.fail(method, last or "no answer")

    def _proven_ips(self) -> list[str]:
        """Peer IPv4 addresses that already carry a verified path, best first."""
        out: list[str] = []
        if self.link is None:
            return out
        for p in sorted(self.link.path_objects(), key=self.link._rtt):
            remote = getattr(p, "remote", None)
            ip = str(remote[0]).split("%")[0] if remote else ""
            if ip and ":" not in ip and ip not in out and ip in self._peer_ips():
                out.append(ip)
        return out

    async def _wrapped(self, method: str, wrapper: str, tls: bool) -> None:
        ports = (self.peer_offer or {}).get("ports") or {}
        port = int(ports.get("tls" if tls else "tcp") or 0)
        if not port or not self.peer_listen:
            self.skip(method, "the peer has no listener for it")
            return
        # every peer address reaches the same machine: dial those already proven, else the best 3
        ips = self._proven_ips()[:2] or self._peer_ips()[:3]
        await self._dial_any(method, [(ip, port) for ip in ips], wrapper, tls)

    # UDP discovery (broadcast, multicast) -------------------------------------------------------

    async def _raw_checks(self, method: str, ep: UdpEndpoint | None, targets: list[Any]) -> None:
        mux, keys = self.mux, self.keys
        if mux is None or keys is None or ep is None or not targets:
            self.fail(method, "no socket or no target")
            return
        state = SendState(keys)
        self.attempted(method)
        for delay in (0.0, 0.1, 0.2, 0.4, 0.8, 1.0, 1.5, 2.0):
            if self.stopping or method in self._done:
                return
            await asyncio.sleep(delay)
            for t in targets:
                mux.send_raw_check(ep, t, method, state)
        if method not in self._done:
            self.fail(method, "no answer (the network may filter broadcast or multicast)")

    async def _broadcast(self, method: str) -> None:
        port = int(((self.peer_offer or {}).get("ports") or {}).get("udp4") or 0)
        if not port:
            self.skip(method, "the peer has no IPv4 UDP socket")
            return
        if method == "bcast":
            targets = [("255.255.255.255", port)]
        else:
            targets = [(b, port) for b in netinfo.broadcast_addresses() if b != "255.255.255.255"]
        await self._raw_checks(method, self.ep4, targets)

    async def _multicast(self, method: str) -> None:
        ports = (self.peer_offer or {}).get("ports") or {}
        if method == "mcast4":
            port = int(ports.get("udp4") or 0)
            if not port:
                self.skip(method, "the peer has no IPv4 UDP socket")
                return
            await self._raw_checks(method, self.ep4, [(discovery.MCAST4, port)])
        else:
            port = int(ports.get("udp6") or 0)
            if not port or self.ep6 is None:
                self.skip(method, "no IPv6 UDP socket on one side")
                return
            targets = [netinfo.sockaddr(discovery.MCAST6, port, s) for s in netinfo.link_local_scopes()]
            await self._raw_checks(method, self.ep6, targets)

    # name and service discovery, then TCP ---------------------------------------------------------

    async def _search(self, method: str) -> None:
        sid = str((self.peer_offer or {}).get("sid") or "")
        if not sid:
            self.skip(method, "the peer sent no session id")
            return
        self.attempted(method)
        found = await discovery.search(method, sid, timeout=min(5.0, self.cfg.timeout))
        if not found:
            self.fail(method, "no answer (multicast filtered, or the peer's responder could not bind its port)")
            return
        await self._dial_any(method, found)

    async def _bonjour(self) -> None:
        sid = str((self.peer_offer or {}).get("sid") or "")
        if self.bonjour is None:
            if self.results["bonjour"].status == "pending":
                self.fail("bonjour", "mDNS service registration is not running")
            return
        self.attempted("bonjour")
        reg = getattr(self, "_bonjour_task", None)
        if reg is not None and not reg.done():
            await asyncio.wait({reg}, timeout=5.0)
        found = await self.bonjour.lookup(sid, timeout=min(5.0, self.cfg.timeout))
        found = [(ip, p) for ip, p in found if not ip.startswith("fe80")]
        if not found:
            self.fail("bonjour", "the peer's _punchy._tcp service was not found")
            return
        await self._dial_any("bonjour", found)

    async def _by_name(self, method: str) -> None:
        offer = self.peer_offer or {}
        host = str(offer.get("host") or "")
        port = int((offer.get("ports") or {}).get("tcp") or 0)
        if not host or not port or not self.peer_listen:
            self.skip(method, "the peer sent no host name or listener")
            return
        self.attempted(method)
        if method == "mdnsname":
            ips = await discovery.mdns_name_resolve(host)
        elif method == "llmnr":
            ips = await discovery.llmnr_resolve(host)
        else:
            ips = await discovery.netbios_resolve(host, self._peer_ips())
        ips = [ip for ip in ips if not ip.startswith("fe80")]
        if not ips:
            self.fail(method, f"{host} did not resolve")
            return
        await self._dial_any(method, [(ip, port) for ip in ips])

    async def _icmp(self) -> None:
        ips = self._peer_ips()
        if not ips:
            self.skip("icmp", "no IPv4 address to ping")
            return
        self.attempted("icmp")
        results = await asyncio.gather(*(discovery.icmp_echo(ip) for ip in ips[:6]))
        best = min(((r, ip) for r, ip in zip(results, ips) if r is not None), default=None)
        if best is None:
            self.fail("icmp", "no echo reply (blocked, or unprivileged ping is not allowed here)")
        else:
            self.ok("icmp", best[0], f"echo from {best[1]} (reachability only)")

    # NAT techniques -------------------------------------------------------------------------------

    def _on_nat(self) -> None:
        mine, peer = self.my_nat, self.peer_nat
        if mine is None or peer is None or self.keys is None or self.ep4 is None or not self.active:
            return
        if "udp-predict" in self.active and "udp-predict" not in self._started:
            if peer.symmetric and peer.delta and peer.mapped_b:
                self._started.add("udp-predict")
                self.spawn(self._predict(peer))
            else:
                self.skip("udp-predict", "the peer's NAT is not a sequential symmetric NAT")
        if "udp-birthday" in self.active and "udp-birthday" not in self._started:
            if mine.symmetric or peer.symmetric:
                self._started.add("udp-birthday")
                self.spawn(self._birthday(mine, peer))
            else:
                self.skip("udp-birthday", "neither NAT is symmetric")

    async def _predict(self, peer: stun.NatInfo) -> None:
        offered = [tuple(x) for x in (self.peer_offer or {}).get("predict") or []]
        targets = offered or predict_ports(peer, self.cfg.predict_ports)
        mux, ep, keys = self.mux, self.ep4, self.keys
        assert mux is not None and ep is not None and keys is not None
        state = SendState(keys)
        self.attempted("udp-predict")
        end = self.loop.time() + min(self.cfg.timeout, 15.0)
        while not self.stopping and "udp-predict" not in self._done and self.loop.time() < end:
            for t in targets:
                mux.send_raw_check(ep, (str(t[0]), int(t[1])), "udp-predict", state)
            await asyncio.sleep(0.3)
        if "udp-predict" not in self._done:
            self.fail("udp-predict", f"no answer on {len(targets)} predicted ports")

    async def _birthday(self, mine: stun.NatInfo, peer: stun.NatInfo) -> None:
        mux, keys = self.mux, self.keys
        assert mux is not None and keys is not None and self.ep4 is not None
        target = peer.mapped
        srflx = next((c for c in self.remote_cands if c.proto == "udp" and c.type == "srflx"), None)
        if srflx is not None:
            target = (srflx.ip, srflx.port)
        if target is None:
            self.fail("udp-birthday", "the peer has no public mapping")
            return
        self.attempted("udp-birthday")
        end = self.loop.time() + self.cfg.birthday_time
        jobs = []
        if mine.symmetric:
            for _ in range(self.cfg.birthday_sockets):
                try:
                    ep = await UdpEndpoint.bind(socket.AF_INET, 0)
                except OSError:
                    break
                ep.label = "birthday"
                ep.handler = mux.on_packet
                self.extra_eps.append(ep)
                jobs.append(self._birthday_socket(ep, target, end))
        if peer.symmetric:
            jobs.append(self._birthday_spray(target[0], end))
        await asyncio.gather(*jobs)
        if "udp-birthday" not in self._done:
            self.fail("udp-birthday", "no port pair met within the time limit")

    async def _birthday_socket(self, ep: UdpEndpoint, target: tuple[str, int], end: float) -> None:
        mux = self.mux
        assert mux is not None
        path = mux.path_for(ep, target, "udp-birthday")
        while not self.stopping and "udp-birthday" not in self._done and self.loop.time() < end:
            mux.send_check(path, "udp-birthday")
            await asyncio.sleep(0.5)

    async def _birthday_spray(self, ip: str, end: float) -> None:
        mux, ep, keys = self.mux, self.ep4, self.keys
        assert mux is not None and ep is not None and keys is not None
        state = SendState(keys)
        while not self.stopping and "udp-birthday" not in self._done and self.loop.time() < end:
            for _ in range(32):
                mux.send_raw_check(ep, (ip, random.randint(1024, 65535)), "udp-birthday", state)
            await asyncio.sleep(0.1)

    # relays, tunnel and transports --------------------------------------------------------------

    async def _relays(self) -> None:
        keys = self.keys
        assert keys is not None
        urls = [u for u in self.cfg.relay_list() if u.startswith("punchy://")]
        urls += [
            u
            for u in (self.peer_offer or {}).get("relays") or []
            if isinstance(u, str) and u.startswith("punchy://") and u not in urls
        ]
        if not urls:
            self.skip("relay", "no punchy relay configured (Config.relays)")
            return
        self.attempted("relay")
        from .signaling.rendezvous import parse_hostport

        async def one(url: str) -> TcpPath:
            host, port = parse_hostport(url[len("punchy://") :], 7601)
            line = f"PUNCHY-RELAY1 {keys.relay_token}\n".encode()
            _, proto = await asyncio.wait_for(
                self.loop.create_connection(lambda: _RelayHandshake(line), host, port), 5.0
            )
            transport, rest = await asyncio.wait_for(proto.result, max(1.0, self._window_left()))
            rest += bytes(proto.extra)
            path = self._make_path("relay")
            wrappers._hand_over(transport, path, rest)
            r = await asyncio.wait_for(path.ready, 5.0)
            if r is None:
                raise OSError(path.fail_reason or "handshake failed")
            return path

        last = ""
        for fut in asyncio.as_completed([one(u) for u in urls]):
            try:
                path = await fut
            except (OSError, asyncio.TimeoutError, ValueError) as e:
                last = str(e) or type(e).__name__
                continue
            self.ok("relay", None, f"via {fmt_addr(path.remote)}")
            self._add_path(path)
            return
        self.fail("relay", last or "no relay answered")

    async def _tunnel(self) -> None:
        if self.sig is None:
            self.skip("tunnel", "needs a live signaling channel (offers were exchanged out of band)")
            return
        if not self.cfg.tunnel:
            self.skip("tunnel", "off (Config.tunnel=False)")
            return
        if not (self.peer_offer or {}).get("tunnel", False):
            self.skip("tunnel", "the peer has the tunnel off")
            return
        if self.cfg.tunnel_delay > 0:
            await asyncio.sleep(self.cfg.tunnel_delay)
            if self.link is not None and any(not p.is_tunnel for p in self.link._paths):
                self.skip("tunnel", "a direct path was found first")
                return
        self.attempted("tunnel")
        pipe = _SignalPipe(self)
        self.signal_handlers["tun"] = pipe.on_message
        path = self._make_path("tunnel")
        path.kind = "signaling"
        attach_pipe(path, pipe, "signaling")
        self.tunnel_path = path
        try:
            r = await asyncio.wait_for(path.ready, max(1.0, self._window_left()))
        except asyncio.TimeoutError:
            r = None
        if r is None:
            self.fail("tunnel", "the signaling channel did not carry the tunnel")
            path.close()
            return
        self.ok("tunnel", None, "over the signaling channel")
        self._add_path(path)

    async def _transport(self, t: ByteTransport, info: Any) -> None:
        keys = self.keys
        assert keys is not None
        self.attempted(t.method)
        try:
            pipe = await asyncio.wait_for(
                t.open(keys.controlling, info if isinstance(info, dict) else None), self.cfg.timeout
            )
            if pipe is None and not keys.controlling:
                self.skip(t.method, "the peer dials in over it; that path shows as tcp-inbound")
                return
            if pipe is None:
                raise OSError("no connection")
            path = self._make_path(t.method)
            path.kind = t.kind
            attach_pipe(path, pipe, t.method)
            r = await asyncio.wait_for(path.ready, 15.0)
            if r is None:
                raise OSError(path.fail_reason or "handshake failed")
        except Exception as e:
            self.fail(t.method, str(e) or type(e).__name__)
            return
        self.ok(t.method, None, "")
        self._add_path(path)

    # QUIC, WebRTC, relays and the tunnel --------------------------------------------------------

    def _want_quic(self) -> bool:
        return self.cfg.quic and any(self.cfg.allows(m) for m in QUIC_METHODS)

    def _want_webrtc(self) -> bool:
        return self.cfg.webrtc and any(self.cfg.allows(m) for m in WEBRTC_METHODS)

    def _preload(self) -> None:
        """Start the heavy imports on a worker thread, in the order they are needed."""
        names = []
        if self._want_quic():
            names.append("punchy.quic")
        if self.cfg.discovery and self.cfg.allows("bonjour"):
            names.append("zeroconf.asyncio")
        if self._want_webrtc():
            names.append("aiortc")
        _preload.start(*names)

    async def _extras_prepare(self) -> None:
        if self._extras_ready:
            return
        self._extras_ready = True
        cfg = self.cfg
        if self._want_quic():
            try:
                quic = await _preload.load("punchy.quic")
                self.extras.append(quic.QuicManager(self))
            except ImportError as e:
                for m in QUIC_METHODS:
                    self.fail(m, f"aioquic failed to import: {e}")
        elif not cfg.quic:
            for m in QUIC_METHODS:
                self.skip(m, "off (Config.quic=False)")
        if self._want_webrtc():
            from .webrtc import WebRtcManager

            wm = WebRtcManager(self)
            wm.start()
            self.extras.append(wm)
        elif not cfg.webrtc:
            for m in WEBRTC_METHODS:
                self.skip(m, "off (Config.webrtc=False)")
        if not cfg.relay_list():
            for m in ("relay", "turn-udp", "turn-tcp"):
                self.skip(m, "no relays configured (opt-in: Config.relays)")
        if not cfg.tunnel:
            self.skip("tunnel", "off (Config.tunnel=False)")


async def connect(signaling: Signaling, config: Config | None = None, **overrides: Any) -> Any:
    """Connect over a live ``signaling`` channel; both sides call it. Returns a :class:`punchy.Link`.

    The offer goes over the channel at once with the host candidates; STUN, router and relay
    results follow as they arrive. Returns once the first path works (plus ``grace``); checks,
    the speed test and the move to the fastest path continue in the background. Keyword
    arguments override fields of ``config``, e.g. ``connect(sig, psk="secret")``.
    """
    from .link import Link

    link = Link(make_config(config, overrides))
    await link.connect_with(signaling)
    return link


def make_config(config: Config | None, overrides: dict[str, Any]) -> Config:
    """``config`` with keyword overrides applied (a new object when there are overrides)."""
    if not overrides:
        return config or Config()
    base = dict(config.__dict__) if config else {}
    base.update(overrides)
    return Config(**base)


def _reuse(s: socket.socket) -> None:
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if hasattr(socket, "SO_REUSEPORT"):
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        except OSError:
            pass


def _set_ttl(s: socket.socket, fam: int, ttl: int) -> None:
    try:
        if fam == socket.AF_INET6:
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, ttl)
        else:
            s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
    except OSError:
        pass


IMPLEMENTATION: dict[str, str] = {
    **{
        m: "Agent._udp_checks"
        for m in (
            "udp-host",
            "udp-ll",
            "udp-ipv6",
            "udp-public",
            "udp-overlay",
            "udp-teredo",
            "udp-upnp",
            "udp-natpmp",
            "udp-pcp",
            "udp-srflx",
            "udp-hairpin",
        )
    },
    "udp-prflx": "Agent.on_inbound_check",
    "udp-predict": "Agent._predict",
    "udp-birthday": "Agent._birthday",
    "bcast": "Agent._broadcast",
    "dbcast": "Agent._broadcast",
    "mcast4": "Agent._multicast",
    "mcast6": "Agent._multicast",
    **{
        m: "Agent._tcp_connect"
        for m in (
            "tcp-host",
            "tcp-ll",
            "tcp-ipv6",
            "tcp-public",
            "tcp-overlay",
            "tcp-teredo",
            "tcp-upnp",
            "tcp-natpmp",
            "tcp-pcp",
            "tcp-pp",
            "tcp-hairpin",
        )
    },
    "tcp-simopen": "Agent._simopen",
    "tcp-lowttl": "Agent._simopen",
    "tcp-inbound": "Agent._inbound_ready",
    "tfo": "Agent._wrapped",
    "bonjour": "Agent._bonjour",
    "mdnsname": "Agent._by_name",
    "llmnr": "Agent._by_name",
    "netbios": "Agent._by_name",
    "ssdp": "Agent._search",
    "wsd": "Agent._search",
    "tls": "Agent._wrapped",
    "http": "Agent._wrapped",
    "https": "Agent._wrapped",
    "ws": "Agent._wrapped",
    "wss": "Agent._wrapped",
    "quic": "punchy.quic.QuicManager.on_udp_path",
    "quicdg": "punchy.quic.QuicManager._probe_datagram",
    "quic-punch": "punchy.quic.QuicManager.on_udp_path",
    "webrtc": "punchy.webrtc.WebRtcManager._await",
    "webrtcu": "punchy.webrtc.WebRtcManager._await",
    "icmp": "Agent._icmp",
    "relay": "Agent._relays",
    "turn-udp": "Agent.allocate_relays",
    "turn-tcp": "Agent.allocate_relays",
    "tunnel": "Agent._tunnel",
}
"""Which function carries out each method (the README's mapping table is built from this)."""


def _num(v: Any) -> float | None:
    return float(v) if v is not None else None


def _mbps(v: float | None) -> str:
    return f"{v:.1f}" if v is not None else "?"
