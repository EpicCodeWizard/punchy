"""The method registry: every way punchy tries to reach a peer, and how each maps to the
link-probe catalogue it was ported from."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class MethodInfo:
    """A connection method."""

    name: str
    transport: str
    """``udp``, ``tcp``, ``quic``, ``webrtc``, ``icmp`` or ``signaling``."""
    description: str
    carries_data: bool = True
    """False for reachability-only methods (ICMP)."""
    extra: str = ""
    """The pip extra it needs, if any."""


@dataclass
class MethodResult:
    """What one method did.

    ``status`` is ``ok``, ``failed``, ``skipped`` or ``pending``. ``ms`` is the time from the
    start of the race to the first success; ``rtt_ms`` the round trip seen while connecting;
    ``latency_ms`` and ``throughput_mbps`` come from the speed test (``None`` until it ran).
    ``detail`` explains a failure or skip.
    """

    name: str
    status: str = "pending"
    ms: float | None = None
    rtt_ms: float | None = None
    detail: str = ""
    latency_ms: float | None = None
    throughput_mbps: float | None = None

    @property
    def ok(self) -> bool:
        return self.status == "ok"

    def __str__(self) -> str:
        parts = [f"{self.name:<14} {self.status:<8}"]
        if self.ms is not None:
            parts.append(f"after {self.ms:7.1f} ms")
        if self.latency_ms is not None:
            parts.append(f"latency {self.latency_ms:.2f} ms")
        elif self.rtt_ms is not None:
            parts.append(f"rtt {self.rtt_ms:.2f} ms")
        if self.throughput_mbps is not None:
            parts.append(f"{self.throughput_mbps:.0f} Mbit/s")
        if self.detail:
            parts.append(self.detail)
        return "  ".join(parts)


def _m(name: str, transport: str, description: str, carries: bool = True, extra: str = "") -> MethodInfo:
    return MethodInfo(name, transport, description, carries, extra)


METHODS: tuple[MethodInfo, ...] = (
    # direct UDP to a candidate address
    _m("udp-host", "udp", "UDP to the peer's private IPv4 address"),
    _m("udp-ll", "udp", "UDP to the peer's IPv6 link-local address, tried on each local interface"),
    _m("udp-ipv6", "udp", "UDP to the peer's global or ULA IPv6 address (firewalls open by simultaneous send)"),
    _m("udp-public", "udp", "UDP to a public IPv4 address bound on the peer's own interface"),
    _m("udp-overlay", "udp", "UDP to the peer's overlay VPN address (CGNAT 100.64/10 range, fd7a:115c:a1e0::/48)"),
    _m("udp-teredo", "udp", "UDP to the peer's Teredo IPv6 address"),
    _m("udp-upnp", "udp", "UDP to a port the peer mapped on its router with UPnP-IGD"),
    _m("udp-natpmp", "udp", "UDP to a port the peer mapped on its router with NAT-PMP"),
    _m("udp-pcp", "udp", "UDP to a port (or IPv6 pinhole) the peer opened on its router with PCP"),
    _m("udp-srflx", "udp", "UDP hole punch to the peer's STUN-mapped address (simultaneous send)"),
    _m("udp-hairpin", "udp", "UDP to the peer's public address through a shared NAT (hairpin)"),
    _m("udp-prflx", "udp", "UDP to where the peer's packets actually came from (peer-reflexive)"),
    _m("udp-predict", "udp", "UDP hole punch with port prediction (sequential symmetric NAT)"),
    _m("udp-birthday", "udp", "UDP birthday-paradox spray over many ports (symmetric NAT)"),
    # UDP discovery by broadcast and multicast
    _m("bcast", "udp", "UDP check to the limited broadcast 255.255.255.255; the peer answers from its real address"),
    _m("dbcast", "udp", "UDP check to each local subnet's directed broadcast"),
    _m("mcast4", "udp", "UDP check to the IPv4 multicast group 239.255.77.77"),
    _m("mcast6", "udp", "UDP check to the IPv6 link-local multicast group ff02::7a7a"),
    # direct TCP to a candidate address
    _m("tcp-host", "tcp", "TCP to the peer's private IPv4 address"),
    _m("tcp-ll", "tcp", "TCP to the peer's IPv6 link-local address"),
    _m("tcp-ipv6", "tcp", "TCP to the peer's global or ULA IPv6 address"),
    _m("tcp-public", "tcp", "TCP to a public IPv4 address bound on the peer's own interface"),
    _m("tcp-overlay", "tcp", "TCP to the peer's overlay VPN address"),
    _m("tcp-teredo", "tcp", "TCP to the peer's Teredo IPv6 address"),
    _m("tcp-upnp", "tcp", "TCP to a port the peer mapped with UPnP-IGD"),
    _m("tcp-natpmp", "tcp", "TCP to a port the peer mapped with NAT-PMP"),
    _m("tcp-pcp", "tcp", "TCP to a port the peer mapped with PCP"),
    _m("tcp-pp", "tcp", "TCP to the peer's public IP and its local TCP port (port-preserving NAT)"),
    _m("tcp-hairpin", "tcp", "TCP to the peer's public address through a shared NAT (hairpin)"),
    _m("tcp-simopen", "tcp", "TCP simultaneous open (TCP hole punch) from the listening port"),
    _m("tcp-lowttl", "tcp", "TCP simultaneous open with a low-TTL first SYN that only opens the local NAT"),
    _m("tcp-inbound", "tcp", "TCP connection the peer opened to this side's listener"),
    _m("tfo", "tcp", "TCP with TCP Fast Open switched on (data in the SYN where the OS supports it)"),
    # name and service discovery, then TCP
    _m("bonjour", "tcp", "mDNS/DNS-SD service discovery (zeroconf), then TCP", extra="mdns"),
    _m("mdnsname", "tcp", "mDNS <host>.local resolution by the OS, then TCP"),
    _m("llmnr", "tcp", "LLMNR name query (224.0.0.252:5355), then TCP"),
    _m("netbios", "tcp", "NetBIOS name query (UDP 137 broadcast), then TCP"),
    _m("ssdp", "tcp", "SSDP (UPnP discovery) search for the peer, then TCP"),
    _m("wsd", "tcp", "WS-Discovery probe for the peer, then TCP"),
    # wrapped TCP
    _m("tls", "tcp", "TLS over TCP with a pinned self-signed certificate"),
    _m("http", "tcp", "HTTP/1.1 request upgraded to the punchy protocol"),
    _m("https", "tcp", "HTTP/1.1 upgrade inside TLS, pinned certificate"),
    _m("ws", "tcp", "WebSocket (binary messages)"),
    _m("wss", "tcp", "WebSocket over TLS, pinned certificate"),
    # QUIC and WebRTC
    _m("quic", "quic", "QUIC stream on a verified LAN UDP path, reusing its socket", extra="quic"),
    _m("quicdg", "quic", "QUIC DATAGRAM frames (RFC 9221) on the QUIC path", extra="quic"),
    _m("quic-punch", "quic", "QUIC stream on a hole-punched UDP path, reusing its socket", extra="quic"),
    _m(
        "webrtc",
        "webrtc",
        "WebRTC data channel, reliable and ordered (aiortc ICE, STUN unless disabled)",
        extra="webrtc",
    ),
    _m("webrtcu", "webrtc", "WebRTC data channel, unreliable and unordered", extra="webrtc"),
    # reachability and last resort
    _m("icmp", "icmp", "ICMP echo with a payload (reachability only, no admin rights)", carries=False),
    _m("wifi-direct", "tcp", "Wi-Fi Direct group formed through WinRT, then TCP over it", extra="wifidirect"),
    _m("relay", "tcp", "Through a punchy relay server you run (opt-in, end-to-end encrypted)"),
    _m("turn-udp", "udp", "Through a TURN server (RFC 8656), UDP to the server (opt-in)"),
    _m("turn-tcp", "udp", "Through a TURN server, TCP to the server, UDP relay (opt-in)"),
    _m("tunnel", "signaling", "Last resort: data over the live signaling channel you supplied (end-to-end encrypted)"),
)

METHOD_NAMES: tuple[str, ...] = tuple(m.name for m in METHODS)
_BY_NAME = {m.name: m for m in METHODS}

CATALOGUE: dict[str, str] = {
    # client2same.py set, in catalogue order
    "same:tcp": "tcp-host",
    "same:tcp6ll": "tcp-ll",
    "same:tcp6": "tcp-ipv6",
    "same:tfo": "tfo",
    "same:udp": "udp-host",
    "same:udp6ll": "udp-ll",
    "same:udp6": "udp-ipv6",
    "same:bcast": "bcast",
    "same:dbcast": "dbcast",
    "same:mcast4": "mcast4",
    "same:mcast6": "mcast6",
    "same:bonjour": "bonjour",
    "same:mdnsname": "mdnsname",
    "same:llmnr": "llmnr",
    "same:netbios": "netbios",
    "same:ssdp": "ssdp",
    "same:wsd": "wsd",
    "same:tls": "tls",
    "same:http": "http",
    "same:https": "https",
    "same:ws": "ws",
    "same:wss": "wss",
    "same:quic": "quic",
    "same:quicdg": "quicdg",
    "same:webrtc": "webrtc",
    "same:webrtcu": "webrtcu",
    "same:icmp": "icmp",
    # client2diff.py set, in catalogue order
    "diff:udp-host": "udp-host",
    "diff:udp-public": "udp-public",
    "diff:udp-overlay": "udp-overlay",
    "diff:udp-ipv6": "udp-ipv6",
    "diff:udp-teredo": "udp-teredo",
    "diff:udp-srflx": "udp-srflx",
    "diff:udp-upnp": "udp-upnp",
    "diff:udp-natpmp": "udp-natpmp",
    "diff:udp-pcp": "udp-pcp",
    "diff:udp-predict": "udp-predict",
    "diff:udp-birthday": "udp-birthday",
    "diff:tcp-host": "tcp-host",
    "diff:tcp-public": "tcp-public",
    "diff:tcp-overlay": "tcp-overlay",
    "diff:tcp-ipv6": "tcp-ipv6",
    "diff:tcp-teredo": "tcp-teredo",
    "diff:tcp-pp": "tcp-pp",
    "diff:tcp-upnp": "tcp-upnp",
    "diff:tcp-natpmp": "tcp-natpmp",
    "diff:tcp-pcp": "tcp-pcp",
    "diff:tcp-simopen": "tcp-simopen",
    "diff:tcp-lowttl": "tcp-lowttl",
    "diff:quic-punch": "quic-punch",
    "diff:webrtc": "webrtc",
    "diff:webrtcu": "webrtcu",
}
"""Every entry of the source catalogue (52: 27 same-network, 25 cross-network) and the punchy
method that implements it. Entries that did the same thing in both sets (``same:tcp`` and
``diff:tcp-host``) map to one method. The catalogue has no Bluetooth entries; the source app's
Bluetooth transport is out of scope (punchy is Wi-Fi and IP only)."""

THIRD_PARTY: dict[str, str] = {
    "udp-teredo": "Teredo: a Teredo server and relays (often Microsoft's) may carry the traffic",
    "tcp-teredo": "Teredo: a Teredo server and relays (often Microsoft's) may carry the traffic",
    "udp-overlay": "overlay network: its own relays (for example Tailscale DERP) may carry the traffic",
    "tcp-overlay": "overlay network: its own relays (for example Tailscale DERP) may carry the traffic",
    "relay": "your punchy relay server carries the (encrypted) traffic",
    "turn-udp": "the TURN server carries the (encrypted) traffic",
    "turn-tcp": "the TURN server carries the (encrypted) traffic",
    "tunnel": "your signaling channel carries the (encrypted) traffic",
}
"""Methods whose traffic may cross a third party's server. Shown in ``Link.top()``."""

EXCLUDED: dict[str, str] = {
    "bluetooth (BLE GATT, RFCOMM, L2CAP CoC, PAN)": "out of scope: punchy is Wi-Fi and IP only",
}
"""Methods deliberately left out, with the reason."""


def method_info(name: str) -> MethodInfo | None:
    """The registry entry for ``name``, or None."""
    return _BY_NAME.get(name)


def method_rank(name: str) -> int:
    """The method's place in the registry (lower is listed first)."""
    try:
        return METHOD_NAMES.index(name)
    except ValueError:
        return len(METHOD_NAMES)
