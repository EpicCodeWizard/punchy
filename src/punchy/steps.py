"""Standalone step functions, for driving a connect by hand or inspecting a network.

The same steps run inside :class:`punchy.Link`; these versions work without one.
"""

from __future__ import annotations

import socket
from collections.abc import Sequence

from . import netinfo, stun
from .candidates import Candidate
from .config import DEFAULT_STUN
from .engine import predict_ports
from .link import Offer, parse_offer
from .portmap import Mapping, map_ports
from .session import rank_paths
from .udp import UdpEndpoint

__all__ = [
    "build_offer",
    "discover_nat",
    "gather_local_candidates",
    "map_router_ports",
    "parse_offer",
    "predict_ports",
    "rank_paths",
]


def gather_local_candidates(
    udp_port: int,
    tcp_port: int = 0,
    *,
    loopback: bool = False,
    local_ips: Sequence[str] | None = None,
    ipv6: bool = True,
) -> list[Candidate]:
    """Host candidates for the given local ports on every interface (no sockets are opened)."""
    if local_ips is not None:
        addrs = [netinfo.LocalAddress(ip, netinfo.family_of(ip), 0, 0, "configured") for ip in local_ips]
    else:
        addrs = netinfo.local_addresses(include_loopback=loopback)
    out: list[Candidate] = []
    for a in addrs:
        if a.family == socket.AF_INET6 and not ipv6:
            continue
        t = a.type
        if t == "loopback":
            t = "host" if a.family == socket.AF_INET else "ipv6"
        out.append(Candidate("udp", a.ip, udp_port, t))
        if tcp_port:
            out.append(Candidate("tcp", a.ip, tcp_port, t))
    return out


async def discover_nat(
    stun_servers: Sequence[str] | None = None,
    *,
    use_public_stun: bool = True,
    port: int = 0,
) -> stun.NatInfo:
    """Public address and NAT type, from a fresh UDP socket. ``stun_servers`` replaces the
    public defaults; with neither, the result is ``unknown``."""
    servers = list(stun_servers) if stun_servers is not None else (list(DEFAULT_STUN) if use_public_stun else [])
    if not servers:
        return stun.NatInfo(type="unknown", detail="no STUN servers (public STUN is off)")
    ep = await UdpEndpoint.bind(socket.AF_INET, port)
    try:
        resolved = await stun.resolve_servers(servers)
        results = []
        for s in resolved:
            m = await ep.stun_query(s)
            if m is not None:
                results.append((s, m))
            if len(results) >= 2 and results[0][0][0] != results[-1][0][0]:
                break
        return stun.classify(ep.local_port, {a.ip for a in netinfo.local_addresses()}, results)
    finally:
        ep.close()


async def map_router_ports(
    ports: Sequence[tuple[str, int]],
    *,
    gateway: str | None = None,
    pmp_port: int = 5351,
    upnp: bool = True,
) -> list[Mapping]:
    """Ask the router to forward ``[("udp", port), ("tcp", port)]`` (NAT-PMP, PCP, UPnP-IGD).
    Call ``await mapping.release()`` on each when done."""
    local = netinfo.primary_ipv4()
    gws = [gateway] if gateway else netinfo.gateway_guesses()
    return await map_ports(local, gws, list(ports), pmp_port=pmp_port, upnp=upnp)


def build_offer(data: dict[str, object]) -> Offer:
    """Wrap an offer dict (as :meth:`punchy.engine.Agent.offer` returns) in an :class:`Offer`."""
    return Offer(dict(data))
