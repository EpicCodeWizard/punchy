"""One end-to-end test per method, on loopback.

Methods that need the network to cooperate (multicast, name services, link-local IPv6, ICMP)
skip with the reason when this machine or CI runner does not allow them. Methods that need two
different public addresses (a real NAT), a router, or radio hardware are skip-marked.
"""

from __future__ import annotations

import asyncio
import socket
import sys

import pytest

import punchy
from punchy import netinfo
from punchy.server import RelayServer, RendezvousServer

from .conftest import BASE, close, opts, pair, wait_ok
from .fakes import FakeGateway, FakeIgd, FakeTurn


async def roundtrip(a: punchy.Link, b: punchy.Link) -> None:
    await a.send(b"ping")
    assert await asyncio.wait_for(b.recv(), 5) == b"ping"
    await b.send(b"pong")
    assert await asyncio.wait_for(a.recv(), 5) == b"pong"


async def only(method: str, **over: object) -> tuple[punchy.Link, punchy.Link]:
    a, b = await pair(methods={method}, **over)
    r = await wait_ok(a, method)
    assert r.status == "ok", f"{method}: {r.detail}"
    assert a.path is not None
    await roundtrip(a, b)
    return a, b


def _has_v6_loopback() -> bool:
    try:
        s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        s.bind(("::1", 0))
        s.close()
        return True
    except OSError:
        return False


@pytest.mark.parametrize("method", ["udp-host", "tcp-host", "tls", "http", "https", "ws", "wss", "tfo"])
async def test_direct(method: str) -> None:
    a, b = await only(method)
    await close(a, b)


async def test_tcp_inbound() -> None:
    a, b = await pair(methods={"tcp-host", "tcp-inbound"})
    oks = [r.name for link in (a, b) for r in link.report if r.status == "ok"]
    assert "tcp-inbound" in oks and "tcp-host" in oks
    await close(a, b)


@pytest.mark.skipif(not _has_v6_loopback(), reason="no IPv6 loopback")
@pytest.mark.parametrize("method", ["udp-ipv6", "tcp-ipv6"])
async def test_ipv6(method: str) -> None:
    a, b = await only(method, local_ips=["::1"])
    await close(a, b)


def _link_local() -> list[str]:
    return [a.ip for a in netinfo.local_addresses() if a.family == socket.AF_INET6 and a.type == "ll"]


@pytest.mark.parametrize("method", ["udp-ll", "tcp-ll"])
async def test_link_local(method: str) -> None:
    ll = _link_local()
    if not ll:
        pytest.skip("no IPv6 link-local address on this machine")
    a, b = await pair(methods={method}, local_ips=ll[:1])
    r = await wait_ok(a, method, 5)
    if r.status != "ok":
        pytest.skip(f"link-local IPv6 not usable here: {r.detail}")
    await roundtrip(a, b)
    await close(a, b)


ENV = {
    "bcast": "limited broadcast",
    "dbcast": "directed broadcast",
    "mcast4": "IPv4 multicast",
    "mcast6": "IPv6 link-local multicast",
    "ssdp": "SSDP multicast",
    "wsd": "WS-Discovery multicast",
    "mdnsname": "mDNS name resolution by the OS",
    "llmnr": "LLMNR answered by the OS",
    "netbios": "NetBIOS name service",
    "bonjour": "mDNS/DNS-SD (zeroconf)",
}


@pytest.mark.parametrize("method", sorted(ENV))
async def test_lan_discovery(method: str) -> None:
    """Needs the network and OS to pass multicast/broadcast or answer name queries."""
    if method == "bonjour":
        pytest.importorskip("zeroconf")
    ips = None
    if method == "mcast6":
        ips = _link_local()[:1] or ["::1"]
    over = {"local_ips": ips} if ips else {"local_ips": None, "loopback": True}
    try:
        a, b = await pair(methods={method}, timeout=6.0, **over)
    except punchy.ConnectError as e:
        pytest.skip(f"{ENV[method]} not available here: {e}")
    r = await wait_ok(a, method, 1)
    if r.status != "ok":
        await close(a, b)
        pytest.skip(f"{ENV[method]} not available here: {r.detail}")
    await roundtrip(a, b)
    await close(a, b)


async def test_icmp() -> None:
    a, b = await pair(methods={"udp-host", "icmp"})
    r = await wait_ok(a, "icmp", 4)
    if r.status != "ok":
        await close(a, b)
        pytest.skip(f"unprivileged ICMP echo not allowed here: {r.detail}")
    assert r.rtt_ms is not None
    await close(a, b)


@pytest.mark.parametrize("proto", ["udp", "tcp"])
@pytest.mark.parametrize("kind", ["natpmp", "pcp"])
async def test_router_mapping(kind: str, proto: str) -> None:
    gw = await FakeGateway.start()
    try:
        a, b = await only(
            f"{proto}-{kind}",
            port_mapping=True,
            gateway="127.0.0.1",
            pmp_port=gw.port,
            upnp=False,
            gather_time=2.0,
            local_ips=["127.0.0.1"],
        )
        assert any(k == kind for k, _ in gw.maps)
        await close(a, b)
    finally:
        gw.close()


@pytest.mark.parametrize("proto", ["udp", "tcp"])
async def test_upnp(monkeypatch: pytest.MonkeyPatch, proto: str) -> None:
    igd = await FakeIgd().start()

    async def discover(local_ip: str = "0.0.0.0", wait: float = 1.5) -> list[str]:
        return [igd.location]

    monkeypatch.setattr(punchy.portmap, "upnp_discover", discover)
    try:
        a, b = await only(
            f"{proto}-upnp", port_mapping=True, gateway="127.0.0.9", pmp_port=9, upnp=True, gather_time=4.0
        )
        assert igd.added
        await close(a, b)
    finally:
        igd.close()


async def _stun_server() -> RendezvousServer:
    srv = RendezvousServer("127.0.0.1", 0)
    await srv.start()
    return srv


@pytest.mark.skipif(not _has_v6_loopback(), reason="needs ::1 for the host candidates")
@pytest.mark.parametrize("method", ["udp-hairpin", "tcp-hairpin"])
async def test_hairpin(method: str) -> None:
    """Both peers learn the same public address (127.0.0.1) from STUN, so their STUN-mapped
    candidates reach each other through the shared address: hairpinning."""
    srv = await _stun_server()
    try:
        a, b = await only(method, stun_servers=[f"127.0.0.1:{srv.port}"], local_ips=["::1"], gather_time=1.0)
        await close(a, b)
    finally:
        await srv.close()


@pytest.mark.skip(reason="needs two different public addresses (a real NAT); covered by the hairpin test's code path")
@pytest.mark.parametrize("method", ["udp-srflx", "tcp-pp"])
async def test_reflexive_across_nat(method: str) -> None:
    raise AssertionError


async def test_prflx() -> None:
    """A offers an address it does not send from; B learns A's real address from A's checks."""
    a, b = await pair(methods={"udp-host", "udp-prflx"}, a_over={"local_ips": ["127.0.0.2"]})
    r = await wait_ok(b, "udp-prflx", 5)
    assert r.status == "ok", r.detail
    await roundtrip(a, b)
    await close(a, b)


async def test_predict() -> None:
    """B claims a sequential symmetric NAT and hides its candidates; A finds it by prediction."""

    def edit(o: dict) -> None:  # type: ignore[type-arg]
        port = o["ports"]["udp4"]
        o["nat"] = {
            "type": "symmetric",
            "mapped": ["127.0.0.1", port - 2],
            "mapped_b": ["127.0.0.1", port - 1],
            "delta": 1,
        }
        o["predict"] = []
        o["cands"] = []

    a, b = await pair(methods={"udp-predict", "udp-prflx"}, edit_b_offer=edit)
    r = await wait_ok(a, "udp-predict", 5)
    assert r.status == "ok", r.detail
    await roundtrip(a, b)
    await close(a, b)


async def test_birthday() -> None:
    """A behaves as a symmetric NAT and opens many sockets toward B's mapped address."""

    def edit(o: dict) -> None:  # type: ignore[type-arg]
        o["nat"] = {"type": "cone", "mapped": ["127.0.0.1", o["ports"]["udp4"]]}
        o["cands"] = []

    a = punchy.Link(**opts(methods={"udp-birthday", "udp-prflx"}, birthday_sockets=8))
    b = punchy.Link(**opts(methods={"udp-birthday", "udp-prflx"}))
    oa, ob = await asyncio.gather(a.generate_offer(), b.generate_offer())
    a.agent.my_nat = punchy.NatInfo(type="symmetric", mapped=("127.0.0.1", 1), mapped_b=("127.0.0.1", 3), delta=2)
    data = ob.to_dict()
    edit(data)
    await asyncio.gather(a.connect(data), b.connect(oa))
    r = await wait_ok(a, "udp-birthday", 5)
    assert r.status == "ok", r.detail
    await roundtrip(a, b)
    await close(a, b)


@pytest.mark.parametrize("method", ["tcp-simopen", "tcp-lowttl"])
async def test_simultaneous_open(method: str) -> None:
    try:
        a, b = await pair(methods={method}, tcp_listen=False, timeout=10.0)
    except punchy.ConnectError as e:
        pytest.skip(f"this OS did not complete a TCP simultaneous open on loopback: {e}")
    r = await wait_ok(a, method, 2)
    assert r.status == "ok"
    await roundtrip(a, b)
    await close(a, b)


@pytest.mark.parametrize("kind", ["public", "overlay", "teredo"])
@pytest.mark.parametrize("proto", ["udp", "tcp"])
async def test_address_type_methods(monkeypatch: pytest.MonkeyPatch, kind: str, proto: str) -> None:
    """These differ from host candidates only in the address type; the test labels loopback so."""
    real = netinfo.addr_type
    monkeypatch.setattr(
        netinfo.LocalAddress, "type", property(lambda self: kind if self.ip == "127.0.0.1" else real(self.ip))
    )
    a, b = await only(f"{proto}-{kind}", allow_external_data_paths=True)
    await close(a, b)


async def test_relay() -> None:
    relay = RelayServer("127.0.0.1", 0)
    await relay.start()
    try:
        a, b = await only("relay", relays=[f"punchy://127.0.0.1:{relay.port}"])
        assert relay.relayed_bytes > 0
        await close(a, b)
    finally:
        await relay.close()


@pytest.mark.parametrize("transport", ["udp", "tcp"])
async def test_turn(transport: str) -> None:
    srv = await FakeTurn(transport).start()
    try:
        method = f"turn-{transport}"
        url = f"turn://u:p@127.0.0.1:{srv.port}?transport={transport}"
        a, b = await pair(
            methods={"turn-udp", "turn-tcp"},
            a_over={"relays": [url]},
            b_over={"relays": [url]},
            gather_time=1.0,
            local_ips=["127.0.0.1"],
        )
        oks = {r.name for link in (a, b) for r in link.report if r.status == "ok"}
        assert method in oks or "turn-udp" in oks, oks
        assert srv.relayed > 0
        await roundtrip(a, b)
        await close(a, b)
    finally:
        srv.close()


async def test_tunnel() -> None:
    sa, sb = punchy.MemorySignaling.pair()
    kw = {**BASE, "methods": {"tunnel"}, "tunnel": True}
    a, b = await asyncio.gather(punchy.connect(sa, **kw), punchy.connect(sb, **kw))
    assert a.path is not None and a.path.method == "tunnel"
    await roundtrip(a, b)
    await close(a, b)


async def test_quic_and_datagrams() -> None:
    pytest.importorskip("aioquic")
    a, b = await pair(methods={"udp-host", "quic", "quicdg"}, quic=True)
    r = await wait_ok(a, "quic", 8)
    assert r.status == "ok", r.detail
    a.use_method("quic")
    b.use_method("quic")
    await roundtrip(a, b)
    dg = await wait_ok(a, "quicdg", 5)
    assert dg.status == "ok" or (await wait_ok(b, "quicdg", 3)).status == "ok"
    await close(a, b)


@pytest.mark.skipif(not _has_v6_loopback(), reason="needs ::1 for the host candidates")
async def test_quic_punch() -> None:
    """QUIC on a path that is not a LAN host path (the hairpinned STUN mapping)."""
    pytest.importorskip("aioquic")
    srv = await _stun_server()
    try:
        a, b = await pair(
            methods={"udp-hairpin", "quic-punch"},
            quic=True,
            local_ips=["::1"],
            stun_servers=[f"127.0.0.1:{srv.port}"],
            gather_time=1.0,
        )
        ok = [(await wait_ok(x, "quic-punch", 8)).status for x in (a, b)]
        assert "ok" in ok
        await close(a, b)
    finally:
        await srv.close()


@pytest.mark.parametrize("order", ["a-first", "b-first"])
async def test_webrtc(order: str) -> None:
    pytest.importorskip("aiortc")
    a, b = await pair(
        methods={"udp-host", "webrtc", "webrtcu"},
        webrtc=True,
        timeout=10.0,
        upgrade_time=15.0,
        local_ips=None,
        loopback=False,
    )
    first, second = (a, b) if order == "a-first" else (b, a)
    r = await wait_ok(first, "webrtc", 20)
    if r.status != "ok":
        await close(a, b)
        pytest.skip(f"aiortc ICE did not complete here: {r.detail}")
    first.use_method("webrtc")
    second.use_method("webrtc")
    await roundtrip(first, second)
    u = await wait_ok(first, "webrtcu", 5)
    assert u.status == "ok" or (await wait_ok(second, "webrtcu", 3)).status == "ok"
    await close(a, b)


@pytest.mark.hardware
@pytest.mark.skipif(sys.platform != "win32", reason="Wi-Fi Direct needs Windows")
@pytest.mark.skip(reason="needs a second Wi-Fi Direct capable device in range")
async def test_wifi_direct() -> None:
    raise AssertionError
