"""Connection settings."""

from __future__ import annotations

import logging
from collections.abc import Collection, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from .methods import METHOD_NAMES

if TYPE_CHECKING:
    from .crypto import Identity

DEFAULT_STUN: tuple[str, ...] = (
    "stun.l.google.com:19302",
    "stun.cloudflare.com:3478",
    "stun1.l.google.com:19302",
)


PUBLIC_RELAYS: tuple[str, ...] = ()
"""Public relays that need no account. Empty on purpose; see the README's relay section."""

SETUP_SERVERS: tuple[str, ...] = ()
"""Public rendezvous servers for setup. Empty: no public punchy rendezvous is run; pass your
own in ``setup_servers`` (the STUN list above is the public setup service that ships)."""

EXTERNAL_DATA_METHODS = frozenset(
    {"relay", "turn-udp", "turn-tcp", "udp-teredo", "tcp-teredo", "udp-overlay", "tcp-overlay"}
)
"""Methods whose app data may flow through a third party's server."""
EXTERNAL_DISABLED = "disabled: external data path (Config.allow_external_data_paths)"


@dataclass
class Config:
    """Everything :func:`punchy.connect` can be told. Every field has a working default.

    Both peers should use compatible settings: the same ``psk`` (or none), and each
    other's identity in ``expect_peer`` when identities are used.
    """

    use_public_stun: bool = True
    """Ask public STUN servers (:data:`DEFAULT_STUN`) for the public address and NAT type. Off:
    only the router (UPnP-IGD, NAT-PMP, PCP), the address the peer reports over the first path,
    and port prediction are used. STUN is the only third party punchy ever contacts."""
    stun_servers: Sequence[str] | None = None
    """Your own STUN servers (``host:port``). Given: they replace the defaults, and are used even
    with ``use_public_stun=False``."""
    psk: bytes | str | None = None
    """Pre-shared secret mixed into the key exchange. Stops a malicious signaling channel."""
    identity: Identity | None = None
    """This side's long-term identity (Ed25519). The peer sees its public key."""
    expect_peer: bytes | str | None = None
    """The peer's identity public key (32 raw bytes or hex). Connect fails if it differs."""
    methods: Collection[str] | None = None
    """Only these methods (names from :data:`punchy.METHOD_NAMES`). None: all."""
    exclude: Collection[str] = ()
    """Methods never to use."""
    timeout: float = 15.0
    """Seconds until :func:`connect` gives up."""
    grace: float = 0.02
    """After the first working path, how long to wait for a better one before returning."""
    upgrade_time: float = 10.0
    """How long checks keep running after connect, adding better paths as they appear."""
    allow_external_data_paths: bool = False
    """Allow paths where app data keeps flowing through someone else's server: public relays,
    TURN, Teredo (its relays) and overlay networks (their relays). Off by default: punchy is
    peer-to-peer. Off, those methods are skipped as "disabled: external data path"."""
    relays: Sequence[str] = ()
    """Relay servers you choose to race as data paths: ``punchy://host:port`` (``punchy
    relay``) or ``turn://user:pass@host:port?transport=udp|tcp``. Listing them is an explicit
    choice and enables just these relays, whatever ``allow_external_data_paths`` says. Data
    through them stays end-to-end encrypted; the background re-test keeps trying to promote a
    direct path."""
    use_public_relays: bool = False
    """Also race :data:`PUBLIC_RELAYS` (needs ``allow_external_data_paths``). The list is
    empty: no anonymous public relay met the bar for reliability (see the README)."""
    use_setup_servers: bool = True
    """Use setup-only servers (signaling, rendezvous, one-time setup) from
    :data:`SETUP_SERVERS` and ``setup_servers`` when a helper needs one. They carry signaling
    only, never app data."""
    setup_servers: Sequence[str] = ()
    """Your own setup/rendezvous servers (``host:port``), tried in order as backups."""
    tunnel: bool = False
    """Register the live signaling channel as the last-resort data path (opt-in): when no
    direct path works, the link runs over that channel itself."""
    tunnel_delay: float = 0.0
    """Seconds before the tunnel is opened. 0: at once, in parallel with the direct attempts;
    the link starts on whichever path is first and moves to a direct path when one appears."""
    udp_port: int = 0
    """Local UDP port (0: any)."""
    tcp_port: int = 0
    """Local TCP port (0: the UDP port if free, else any)."""
    ipv4: bool = True
    ipv6: bool = True
    loopback: bool = False
    """Offer loopback addresses as candidates (both peers on one machine, tests)."""
    local_ips: Sequence[str] | None = None
    """Offer only these local addresses as host candidates. None: every interface."""
    port_mapping: bool = True
    """Ask the router for port mappings (UPnP-IGD, NAT-PMP, PCP)."""
    tcp_listen: bool = True
    """Accept inbound TCP. Off: TCP works only by connecting out or simultaneous open."""
    stagger: bool = True
    """Start heavier methods (TLS/HTTP/WebSocket wrappers, name discovery) tens of milliseconds
    after the direct checks, so the first path is found sooner. Every method still runs."""
    discovery: bool = True
    """Answer LAN discovery (SSDP, WS-Discovery, multicast checks, Bonjour) so the peer can
    find this side by name or by search."""
    gather_time: float = 1.5
    """How long building an offer waits for STUN and router answers. Later answers reach the
    peer over the first path that works."""
    speed_test: bool = True
    """After the race, measure each working method (latency plus throughput) and move the link
    to the fastest."""
    speed_bytes: int = 2 << 20
    """Bytes sent per method in the speed test."""
    speed_parallel: int = 3
    """Speed tests run at the same time (they share the network, so keep this small)."""
    switch_margin: float = 0.10
    """A measured path replaces the current one only when it is this much faster."""
    prefer: str = "auto"
    """Reliable path choice: ``auto`` (TCP if its RTT is close to the best UDP), ``tcp``,
    ``udp`` or ``rtt`` (lowest RTT)."""
    congestion: str = "reno"
    """Congestion control on UDP paths: ``reno`` (NewReno with SACK), ``cubic`` or ``fixed``."""
    fixed_window: int = 512
    """Window in packets for ``congestion="fixed"``."""
    cipher: str = "chacha20"
    """``chacha20`` (ChaCha20-Poly1305) or ``aesgcm`` (AES-256-GCM)."""
    keepalive: float = 2.0
    """Seconds between keepalive pings on each path."""
    idle_timeout: float = 10.0
    """A path that has received nothing for this long is dead."""
    recover_time: float = 30.0
    """With every path dead, how long the link keeps re-racing before it gives up and closes."""
    retest_interval: float = 60.0
    """Seconds between background re-tests (failed methods retried, paths re-measured, the
    fastest promoted). 0 turns the re-test off."""
    max_packet: int = 1200
    """Largest UDP datagram punchy starts with (bytes, headers included). Internet paths keep it."""
    mtu_probe: bool = True
    """Probe larger datagrams on LAN paths (a full Ethernet payload) and loopback (up to 60 KB)."""
    stream_window: int = 1 << 20
    """Receive window per stream and for messages, in bytes."""
    send_buffer: int = 16 << 20
    """Most unacknowledged bytes in flight per link before writers wait."""
    max_message: int = 64 << 20
    """Largest message :meth:`Link.send` accepts."""
    datagram_queue: int = 1024
    """Received datagrams kept for :meth:`Link.recv_datagram` (oldest dropped beyond this)."""
    predict_ports: int = 24
    """Ports tried ahead of the peer's last mapping when port prediction applies."""
    birthday_sockets: int = 64
    """Extra sockets a symmetric-NAT side opens for the birthday technique."""
    birthday_time: float = 10.0
    """Seconds the birthday technique runs."""
    low_ttl: int = 3
    """TTL of the first SYN for ``tcp-lowttl``."""
    gateway: str | None = None
    """The router's address for NAT-PMP and PCP. None: detected."""
    pmp_port: int = 5351
    """NAT-PMP/PCP server port (tests point it at a fake gateway)."""
    upnp: bool = True
    """Try UPnP-IGD (SSDP discovery plus SOAP)."""
    quic: bool = True
    """Race QUIC (aioquic) on every verified UDP path, on the same socket: the ``quic``,
    ``quicdg`` and ``quic-punch`` methods. False turns them off."""
    webrtc: bool = True
    """Race a WebRTC data channel (aiortc): the ``webrtc`` and ``webrtcu`` methods. It is
    prepared in the background and joins after the first path. False turns it off."""
    transports: Sequence[object] = ()
    """Extra byte-stream transports (your own :class:`punchy.ByteTransport` subclasses). Each
    is raced like any other method."""
    gateway6: str | None = None
    """The IPv6 router for PCP pinholes. None: detected."""
    debug: bool | int | logging.Logger | None = False
    """Log what the connect does through the standard :mod:`logging` module, under the
    ``"punchy"`` logger: candidates, NAT and router results, every method's start, result and
    connect time, the race winner, speed tests and ranking, path switches, failover, recovery and
    re-tests. True: DEBUG level, printed to stderr when no logging handler is configured. An int:
    that level. A :class:`logging.Logger`: punchy's records go to it. False: nothing (the
    library only adds a NullHandler). Keys, secrets and full offers are never logged."""
    extra: dict[str, object] = field(default_factory=dict)
    """Free-form settings for experiments; ignored by punchy itself."""

    def stun_list(self) -> tuple[str, ...]:
        """The STUN servers this configuration uses (may be empty)."""
        if self.stun_servers is not None:
            return tuple(self.stun_servers)
        return DEFAULT_STUN if self.use_public_stun else ()

    def relay_list(self) -> tuple[str, ...]:
        """The relay URLs this configuration races (may be empty)."""
        out = list(self.relays)
        if self.use_public_relays and self.allow_external_data_paths:
            out += [r for r in PUBLIC_RELAYS if r not in out]
        return tuple(out)

    def external_ok(self, method: str) -> bool:
        """False when ``method`` is an external data path that the settings forbid."""
        if method not in EXTERNAL_DATA_METHODS or self.allow_external_data_paths:
            return True
        return method in ("relay", "turn-udp", "turn-tcp") and bool(self.relays)

    def allows(self, method: str) -> bool:
        """True when ``method`` may be used under these settings."""
        if method in self.exclude or not self.external_ok(method):
            return False
        return self.methods is None or method in self.methods

    def validate(self) -> None:
        """Raise ``ValueError`` on settings that cannot work."""
        unknown = [m for m in (*(self.methods or ()), *self.exclude) if m not in METHOD_NAMES]
        if unknown:
            raise ValueError(f"unknown methods: {', '.join(sorted(unknown))}")
        if self.prefer not in ("auto", "tcp", "udp", "rtt"):
            raise ValueError(f"prefer must be auto, tcp, udp or rtt, not {self.prefer!r}")
        if self.congestion not in ("reno", "cubic", "fixed"):
            raise ValueError(f"congestion must be reno, cubic or fixed, not {self.congestion!r}")
        if self.cipher not in ("chacha20", "aesgcm"):
            raise ValueError(f"cipher must be chacha20 or aesgcm, not {self.cipher!r}")
        if not 576 <= self.max_packet <= 65000:
            raise ValueError("max_packet must be between 576 and 65000")
        if not (self.ipv4 or self.ipv6):
            raise ValueError("at least one of ipv4 and ipv6 must be on")
        if self.stream_window < 16384:
            raise ValueError("stream_window must be at least 16384")
