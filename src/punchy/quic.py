"""QUIC on a punched UDP path (uses aioquic).

On by default; ``Config(quic=False)`` turns it off. The engine imports this module on a
background thread, so aioquic never holds up the event loop. Once a UDP path is verified, the controlling
side opens a QUIC connection on the very socket and address that path uses (the NAT pinhole
is already open), so no extra punching is needed. punchy's UDP packets and QUIC packets share
the socket and are told apart by their first byte (RFC 9443).

Authentication: each side's self-signed certificate fingerprint travels in the hello; the
client pins the server's, then proves it holds the link keys with an HMAC on the first stream.
The QUIC path then carries reliable frames on one stream and datagrams as QUIC DATAGRAM frames.
"""

from __future__ import annotations

import asyncio
import datetime
import hashlib
import hmac
import ssl
from typing import TYPE_CHECKING, Any

from aioquic.buffer import Buffer
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.quic.events import (
    ConnectionTerminated,
    DatagramFrameReceived,
    HandshakeCompleted,
    StreamDataReceived,
)
from aioquic.quic.packet import pull_quic_header
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from .netinfo import addr_key
from .paths import FrameReader, Path, clock, fmt_addr

if TYPE_CHECKING:
    from .engine import Agent
    from .udp import UdpEndpoint

ALPN = "punchy/1"
_LEN = 4


def self_signed() -> tuple[Any, Any, str]:
    """(certificate, private key, sha256 fingerprint hex) for this connect."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "punchy")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=7))
        .sign(key, hashes.SHA256())
    )
    fp = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
    return cert, key, fp


def _no_pacing(conn: QuicConnection) -> None:
    """Turn off aioquic's pacer. It asks for sub-millisecond waits that event-loop timers round
    up (to 15.6 ms on Windows before Python 3.13), which caps throughput near 1 MB/s. The
    congestion window still bounds what is in flight."""
    pacer = getattr(getattr(conn, "_loss", None), "_pacer", None)
    if pacer is not None:
        pacer.update_rate = lambda *a, **k: None
        pacer.packet_time = None
    # ack in the same transmit instead of after a 1 ms timer (which also rounds up to 15.6 ms)
    if hasattr(conn, "_ack_delay"):
        conn._ack_delay = 0.0


def _qrtt(conn: QuicConnection) -> float | None:
    r = getattr(getattr(conn, "_loss", None), "_rtt_smoothed", 0.0)
    return float(r) if r else None


class QuicPath(Path):
    """A path carried by one QUIC connection."""

    kind = "quic"

    def __init__(
        self, mgr: QuicManager, ep: UdpEndpoint, remote: Any, conn: QuicConnection, client: bool, method: str = "quic"
    ) -> None:
        assert mgr.agent.link is not None
        super().__init__(mgr.agent.link, method)
        self.mgr = mgr
        self.ep = ep
        self.remote = remote
        self.conn = conn
        self.client = client
        self._timer: asyncio.TimerHandle | None = None
        self._reader = FrameReader(self._frame)
        self._stream = 0
        self._authed = False
        self.ready: asyncio.Future[QuicPath | None] = self._loop.create_future()
        self.dg_echo: asyncio.Future[float] | None = None
        _no_pacing(conn)

    @property
    def max_datagram(self) -> int:
        return 1100

    # driving the connection -----------------------------------------------------------------

    def receive(self, data: bytes, addr: Any) -> None:
        self.conn.receive_datagram(data, addr, now=self._loop.time())
        self.last_rx = self._loop.time()
        self.bytes_received += len(data)
        self._events()
        self.transmit()
        if self.validated:
            self.link._wake_writers()

    def transmit(self) -> None:
        now = self._loop.time()
        for data, addr in self.conn.datagrams_to_send(now=now):
            self.bytes_sent += len(data)
            self.ep.send(data, addr)
        t = self.conn.get_timer()
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None
        if t is not None and not self.dead:
            self._timer = self._loop.call_at(t, self._on_timer)

    def _on_timer(self) -> None:
        self._timer = None
        self.conn.handle_timer(now=self._loop.time())
        self._events()
        self.transmit()

    def _events(self) -> None:
        ev = self.conn.next_event()
        while ev is not None:
            if isinstance(ev, HandshakeCompleted):
                self._handshake()
            elif isinstance(ev, StreamDataReceived):
                if ev.stream_id == self._stream:
                    self._stream_data(ev.data)
            elif isinstance(ev, DatagramFrameReceived):
                if self._authed:
                    if ev.data == b"\x00QDG?":
                        self.conn.send_datagram_frame(b"\x00QDG!")
                        self.mgr.agent.ok("quicdg", None, "answered a DATAGRAM probe on the QUIC path")
                    elif ev.data == b"\x00QDG!":
                        if self.dg_echo is not None and not self.dg_echo.done():
                            self.dg_echo.set_result(clock())
                    else:
                        self.link._on_datagram(self, ev.data)
            elif isinstance(ev, ConnectionTerminated):
                self._terminated(ev.reason_phrase or "connection closed")
                return
            ev = self.conn.next_event()

    def _token(self) -> bytes:
        keys = self.mgr.agent.keys
        assert keys is not None
        fp = self.mgr.peer_fp if self.client else self.mgr.fingerprint
        return hmac.new(keys.master, b"quic " + fp.encode(), hashlib.sha256).digest()

    def _handshake(self) -> None:
        if not self.client:
            return
        cert = getattr(self.conn.tls, "_peer_certificate", None)
        fp = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest() if cert is not None else ""
        if not fp or fp != self.mgr.peer_fp:
            self.conn.close(error_code=0x100, reason_phrase="certificate pin mismatch")
            self._terminated("certificate pin mismatch")
            return
        self.conn.send_stream_data(self._stream, self._token())
        self._accept()

    def _stream_data(self, data: bytes) -> None:
        if not self._authed:
            if self.client:
                return
            buf = getattr(self, "_auth_buf", b"") + data
            if len(buf) < 32:
                self._auth_buf = buf
                return
            if not hmac.compare_digest(buf[:32], self._token()):
                self.conn.close(error_code=0x101, reason_phrase="bad auth")
                self._terminated("bad auth token")
                return
            self._accept()
            data = buf[32:]
            if not data:
                return
        self._reader.feed(data)

    def _accept(self) -> None:
        self._authed = True
        self.validated = True
        r = _qrtt(self.conn)
        if r:
            self._rtt_sample(r)
        if not self.ready.done():
            self.ready.set_result(self)

    def _terminated(self, reason: str) -> None:
        if not self.ready.done():
            self.ready.set_result(None)
        self.mgr.forget(self)
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None
        if self.validated:
            self._die()
        self.dead = True

    def _frame(self, frame: bytes) -> None:
        self.link._on_frame(self, frame)

    # Path API -------------------------------------------------------------------------------

    def send_frame(self, frame: bytes) -> None:
        if self.dead:
            return
        self.conn.send_stream_data(self._stream, len(frame).to_bytes(_LEN, "big") + frame)
        self._schedule()

    def send_datagram(self, data: bytes) -> None:
        if not self.dead:
            self.conn.send_datagram_frame(data)
            self._schedule()

    def _schedule(self) -> None:
        if not getattr(self, "_tx_pending", False):
            self._tx_pending = True
            self._loop.call_soon(self._flush)

    def _flush(self) -> None:
        self._tx_pending = False
        if not self.dead:
            self.transmit()

    def ping(self) -> None:
        if not self.dead:
            self.conn.send_ping(int(clock() * 1000) & 0xFFFFFFFF)
            self._schedule()
            r = _qrtt(self.conn)
            if r:
                self._rtt_sample(r)

    def writable(self) -> bool:
        """Back-pressure: aioquic keeps unacknowledged stream data in one bytearray and
        slices it per packet, so letting it grow without bound slows every packet down."""
        stream = getattr(self.conn, "_streams", {}).get(self._stream)
        sender = getattr(stream, "sender", None)
        if sender is None:
            return True
        return int(sender._buffer_stop - sender._buffer_start) < (1 << 20)

    def close(self, reason: str = "") -> None:
        if self.dead:
            return
        try:
            self.conn.close(reason_phrase=reason[:100])
            self.transmit()
        except Exception:
            pass
        self._terminated(reason)

    def local_text(self) -> str:
        return f"quic:{self.ep.local_port}"

    def remote_text(self) -> str:
        return fmt_addr(self.remote)


class QuicManager:
    """Runs QUIC on every punchy UDP endpoint of one connect."""

    method = "quic"

    def __init__(self, agent: Agent) -> None:
        self.agent = agent
        self.cert, self.key, self.fingerprint = self_signed()
        self.peer_fp = ""
        self.conns: dict[tuple[int, tuple[str, int, int]], QuicPath] = {}
        self.started_methods: set[str] = set()
        for ep in (agent.ep4, agent.ep6):
            if ep is not None:
                ep.quic_handler = self.on_packet

    @staticmethod
    def _datagram_size(addr: Any) -> int:
        """QUIC packet size for a peer address: big on loopback, a full Ethernet payload on a
        LAN, 1200 bytes across the Internet (aioquic spends about 200 us per packet)."""
        from .netinfo import addr_type

        kind = addr_type(str(addr[0]))
        if kind == "loopback":
            return 16384
        if kind in ("host", "ll"):
            return 1452
        return 1200

    def _config(self, client: bool, addr: Any = None) -> QuicConfiguration:
        c = QuicConfiguration(
            is_client=client,
            alpn_protocols=[ALPN],
            max_datagram_frame_size=65536,
            max_datagram_size=self._datagram_size(addr) if addr is not None else 1200,
            idle_timeout=self.agent.cfg.idle_timeout,
            max_data=64 << 20,
            max_stream_data=32 << 20,
        )
        c.verify_mode = ssl.CERT_NONE
        if not client:
            c.certificate = self.cert
            c.private_key = self.key
        else:
            c.server_name = "punchy"
        return c

    def offer_fields(self) -> dict[str, Any]:
        return {"quic": self.fingerprint}

    def on_hello(self, msg: dict[str, Any]) -> None:
        fp = msg.get("quic")
        if isinstance(fp, str):
            self.peer_fp = fp
        else:
            for m in ("quic", "quicdg", "quic-punch"):
                self.agent.skip(m, "the peer has QUIC off")

    def on_udp_path(self, path: Any) -> None:
        keys = self.agent.keys
        if keys is None or not keys.controlling or not self.peer_fp:
            return
        lan = path.method in ("udp-host", "udp-ll", "udp-ipv6", "bcast", "dbcast", "mcast4", "mcast6")
        method = "quic" if lan else "quic-punch"
        if method in self.started_methods or not self.agent.cfg.allows(method) or method not in self.agent.active:
            return
        self.started_methods.add(method)
        conn = QuicConnection(configuration=self._config(True, path.remote))
        qp = QuicPath(self, path.ep, path.remote, conn, client=True, method=method)
        self.conns[(id(path.ep), addr_key(path.remote))] = qp
        self.agent.attempted(method)
        conn.connect(path.remote, now=qp._loop.time())
        qp.transmit()
        self.agent.spawn(self._await(qp))

    async def _await(self, qp: QuicPath) -> None:
        try:
            r = await asyncio.wait_for(qp.ready, 10.0)
        except asyncio.TimeoutError:
            r = None
        if r is None:
            if qp.client:
                self.agent.fail(qp.method, "QUIC handshake failed or timed out")
            qp.close("timeout")
            return
        if not qp.client:
            # the server learns which kind it was from the path the packets came in on
            path = self.agent.mux.by_addr.get((id(qp.ep), addr_key(qp.remote))) if self.agent.mux else None
            lan = path is not None and path.method in (
                "udp-host",
                "udp-ll",
                "udp-ipv6",
                "bcast",
                "dbcast",
                "mcast4",
                "mcast6",
            )
            qp.method = "quic" if lan or path is None else "quic-punch"
        self.agent.ok(qp.method, qp.rtt, f"{fmt_addr(qp.remote)} on the punched socket")
        self.agent._add_path(qp)
        if self.agent.cfg.allows("quicdg") and qp.client:
            self.agent.spawn(self._probe_datagram(qp))

    async def _probe_datagram(self, qp: QuicPath) -> None:
        self.agent.attempted("quicdg")
        qp.dg_echo = qp._loop.create_future()
        t0 = clock()
        for _ in range(5):
            qp.conn.send_datagram_frame(b"\x00QDG?")
            qp.transmit()
            try:
                t1 = await asyncio.wait_for(asyncio.shield(qp.dg_echo), 0.5)
                self.agent.ok("quicdg", t1 - t0, "DATAGRAM frames echo on the QUIC path")
                return
            except asyncio.TimeoutError:
                continue
        self.agent.fail("quicdg", "no DATAGRAM echo")

    def on_packet(self, ep: UdpEndpoint, data: bytes, addr: Any) -> None:
        key = (id(ep), addr_key(addr))
        qp = self.conns.get(key)
        if qp is None:
            if self.agent.keys is None or self.agent.link is None:
                return
            try:
                header = pull_quic_header(Buffer(data=data), host_cid_length=8)
            except ValueError:
                return
            if header.packet_type is None or not (data[0] & 0x80):
                return
            conn = QuicConnection(
                configuration=self._config(False, addr), original_destination_connection_id=header.destination_cid
            )
            qp = QuicPath(self, ep, addr, conn, client=False)
            self.conns[key] = qp
            self.agent.spawn(self._await(qp))
        qp.receive(data, addr)

    def forget(self, qp: QuicPath) -> None:
        for k, v in list(self.conns.items()):
            if v is qp:
                del self.conns[k]

    def close(self) -> None:
        for qp in list(self.conns.values()):
            qp.close("link closed")
        self.conns.clear()
