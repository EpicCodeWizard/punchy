"""punchy: peer-to-peer links between any two Python programs.

Each side makes an offer, the application carries the offers across however it likes, and
:meth:`Link.connect` tries every way to reach the peer at once (LAN, IPv6, discovery, router
port mapping, UDP and TCP hole punching, port prediction, birthday probing, TLS/HTTP/WebSocket
wrappers, QUIC, WebRTC). The first path that works carries everything else; each method is then
speed tested and the link runs on the fastest, failing over without losing data.

    import asyncio, punchy

    async def main():
        link = punchy.Link()
        offer = await link.generate_offer()
        print(offer.to_string())                       # send this to the peer
        await link.connect(input("peer offer: "))
        await link.test_methods()
        print(link.top(5))
        await link.send(b"hello")
        print(await link.recv())

    asyncio.run(main())
"""

from ._version import __version__
from .candidates import Candidate
from .config import DEFAULT_STUN, EXTERNAL_DATA_METHODS, PUBLIC_RELAYS, SETUP_SERVERS, Config
from .crypto import Identity
from .engine import Agent, connect, predict_ports
from .errors import AuthError, ConnectError, LinkClosed, PunchyError, SignalingError, StreamReset
from .link import Link, LinkEvent, MethodSpeed, Offer, parse_offer
from .methods import CATALOGUE, EXCLUDED, METHOD_NAMES, METHODS, THIRD_PARTY, MethodInfo, MethodResult
from .server import RelayServer, RendezvousServer
from .session import LinkStats, PathInfo, Session, SpeedProgress, SpeedResult, Stream, rank_paths
from .signaling import (
    CallbackSignaling,
    LanSignaling,
    ManualSignaling,
    MemorySignaling,
    QueueSignaling,
    RendezvousSignaling,
    Signaling,
    SweepSignaling,
)
from .steps import discover_nat, gather_local_candidates, map_router_ports
from .stun import NatInfo
from .transport import ByteTransport, Pipe, QueuePipe

__all__ = [
    "CATALOGUE",
    "DEFAULT_STUN",
    "EXCLUDED",
    "EXTERNAL_DATA_METHODS",
    "METHODS",
    "METHOD_NAMES",
    "PUBLIC_RELAYS",
    "SETUP_SERVERS",
    "THIRD_PARTY",
    "Agent",
    "AuthError",
    "ByteTransport",
    "CallbackSignaling",
    "Candidate",
    "Config",
    "ConnectError",
    "Identity",
    "LanSignaling",
    "Link",
    "LinkClosed",
    "LinkEvent",
    "LinkStats",
    "ManualSignaling",
    "MemorySignaling",
    "MethodInfo",
    "MethodResult",
    "MethodSpeed",
    "NatInfo",
    "Offer",
    "PathInfo",
    "Pipe",
    "PunchyError",
    "QueuePipe",
    "QueueSignaling",
    "RelayServer",
    "RendezvousServer",
    "RendezvousSignaling",
    "Session",
    "Signaling",
    "SignalingError",
    "SpeedProgress",
    "SpeedResult",
    "Stream",
    "StreamReset",
    "SweepSignaling",
    "__version__",
    "connect",
    "discover_nat",
    "gather_local_candidates",
    "map_router_ports",
    "parse_offer",
    "predict_ports",
    "rank_paths",
]
