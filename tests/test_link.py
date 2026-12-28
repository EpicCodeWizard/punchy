"""The data layer and the high-level API: failover, speed tests, top(), datagrams, sync
wrapper, server policy, signaling helpers and authentication."""

from __future__ import annotations

import asyncio
import hashlib
import os
import random

import pytest

import punchy
from punchy import paths as paths_mod
from punchy.signaling import ManualSignaling, RendezvousSignaling, SweepSignaling

from .conftest import BASE, close, opts, pair, wait_ok


async def test_messages_streams_and_datagrams() -> None:
    a, b = await pair(methods={"udp-host", "tcp-host"})
    big = os.urandom(3 << 20)
    await a.send(big)
    assert await b.recv() == big
    s = await b.open_stream()
    await s.write(b"stream data")
    await s.close()
    s2 = await a.accept_stream()
    assert await s2.read() == b"stream data"
    assert await s2.read() == b""
    await a.send_datagram(b"dg")
    assert await asyncio.wait_for(b.recv_datagram(), 3) == b"dg"
    await close(a, b)


async def test_failover_keeps_every_byte() -> None:
    """Kill the active path mid-transfer; the transfer completes on the other path, intact."""
    a, b = await pair(methods={"udp-host", "tcp-host"}, idle_timeout=3.0)
    await asyncio.sleep(0.3)
    assert len(a.paths) >= 2
    data = os.urandom(24 << 20)
    want = hashlib.sha256(data).hexdigest()
    s = await a.open_stream()

    async def reader() -> str:
        s2 = await b.accept_stream()
        h = hashlib.sha256()
        while True:
            chunk = await s2.read()
            if not chunk:
                return h.hexdigest()
            h.update(chunk)

    task = asyncio.create_task(reader())
    changes: list[str] = []
    a.on_path_change = lambda old, new: changes.append(f"{old and old.method}->{new and new.method}")
    for i in range(0, len(data), 1 << 20):
        await s.write(data[i : i + (1 << 20)])
        if i == 8 << 20:
            active = a.session._rpath
            assert active is not None
            killed = active.method
            active.close("test kills the active path")
            peer_side = [p for p in b.session._paths if p.kind == active.kind]
            for p in peer_side:
                p.close("test")
    await s.close()
    got = await asyncio.wait_for(task, 60)
    assert got == want
    assert any(c.startswith(killed) for c in changes), changes
    await close(a, b)


async def test_test_methods_subset_and_top() -> None:
    a, b = await pair(methods={"udp-host", "tcp-host", "tls"})
    await asyncio.sleep(0.3)
    tester = a if a.agent.keys and a.agent.keys.controlling else b
    rows = await tester.test_methods(methods=["tcp-host"])
    assert [r.method for r in rows] == ["tcp-host"]
    assert rows[0].throughput_mbps and rows[0].latency_ms is not None
    rows = await tester.test_methods()
    assert {r.method for r in rows} >= {"udp-host", "tcp-host", "tls"}
    top = tester.top(5)
    assert top and top[0].throughput_mbps is not None
    assert all(r.transport in ("udp", "tcp") for r in top)
    kinds = {r.method: (r.reliable, r.datagrams) for r in top}
    assert kinds["udp-host"] == ("arq", "native") and kinds["tcp-host"] == ("tcp", "emulated")
    # the other side got the measurements with the ranking
    other = b if tester is a else a
    await asyncio.sleep(0.3)
    assert other.top(5) and other.top(5)[0].throughput_mbps is not None
    assert a.is_connected and b.is_connected
    await close(a, b)


async def test_datagram_loss_is_tolerated(monkeypatch: pytest.MonkeyPatch) -> None:
    """Drop a fifth of all UDP packets: datagrams arrive partly, reliable data arrives whole."""
    a, b = await pair(methods={"udp-host"})
    real = punchy.udp.UdpEndpoint.send
    rng = random.Random(7)

    def lossy(self, data, addr):  # type: ignore[no-untyped-def]
        if rng.random() < 0.2:
            return
        real(self, data, addr)

    monkeypatch.setattr(punchy.udp.UdpEndpoint, "send", lossy)
    for i in range(300):
        await a.send_datagram(i.to_bytes(4, "big"))
    blob = os.urandom(2 << 20)
    await a.send(blob)
    assert await asyncio.wait_for(b.recv(), 30) == blob
    got = 0
    while True:
        try:
            await asyncio.wait_for(b.recv_datagram(), 0.2)
            got += 1
        except asyncio.TimeoutError:
            break
    assert 100 < got < 300
    assert a.is_connected
    await close(a, b)


async def test_events_and_recovery() -> None:
    a, b = await pair(methods={"udp-host"}, idle_timeout=2.0, recover_time=10.0)
    events: list[str] = []

    async def watch() -> None:
        async for ev in a.events():
            events.append(ev.kind)
            if ev.kind == "reconnect":
                return

    task = asyncio.create_task(watch())
    await asyncio.sleep(0.1)
    for link in (a, b):
        for p in list(link.session._paths):
            p.close("test drops everything")
    await asyncio.wait_for(task, 15)
    assert "disconnect" in events and "reconnect" in events
    await roundtrip_ok(a, b)
    await close(a, b)


async def roundtrip_ok(a: punchy.Link, b: punchy.Link) -> None:
    await a.send(b"x")
    assert await asyncio.wait_for(b.recv(), 5) == b"x"


async def test_external_data_paths_default_off_and_opt_in() -> None:
    relay = punchy.RelayServer("127.0.0.1", 0)
    await relay.start()
    try:
        a, b = await pair(methods={"udp-host", "udp-overlay", "relay"})
        assert a.agent.results["relay"].status == "skipped"
        assert a.agent.results["udp-overlay"].detail.startswith("disabled: external data path")
        await close(a, b)
        a, b = await pair(methods={"udp-host", "relay"}, relays=[f"punchy://127.0.0.1:{relay.port}"])
        assert (await wait_ok(a, "relay")).status == "ok"
        await close(a, b)
        a, b = await pair(methods={"udp-host", "relay"}, allow_external_data_paths=True)
        assert a.agent.results["relay"].status == "skipped"
        assert "no relays configured" in a.agent.results["relay"].detail
        await close(a, b)
    finally:
        await relay.close()


async def test_psk_mismatch_never_connects() -> None:
    with pytest.raises(punchy.ConnectError):
        await pair(methods={"udp-host", "tcp-host"}, a_over={"psk": "one"}, b_over={"psk": "two"}, timeout=2.0)


async def test_identity_pinning() -> None:
    ia, ib = punchy.Identity(), punchy.Identity()
    a, b = await pair(
        methods={"tcp-host"},
        a_over={"identity": ia, "expect_peer": ib.public_hex},
        b_over={"identity": ib, "expect_peer": ia.public_hex},
    )
    assert a.peer_identity == ib.public_key and a.sas == b.sas
    await close(a, b)
    with pytest.raises(punchy.AuthError):
        await pair(
            methods={"tcp-host"},
            a_over={"identity": ia, "expect_peer": punchy.Identity().public_hex},
            b_over={"identity": ib},
        )


async def test_tampered_packets_are_ignored(monkeypatch: pytest.MonkeyPatch) -> None:
    a, b = await pair(methods={"udp-host"})
    real = punchy.udp.UdpEndpoint.send
    flips = {"n": 0}

    def tamper(self, data, addr):  # type: ignore[no-untyped-def]
        if flips["n"] < 50 and len(data) > 40:
            flips["n"] += 1
            real(self, data[:-1] + bytes([data[-1] ^ 1]), addr)
        real(self, data, addr)

    monkeypatch.setattr(punchy.udp.UdpEndpoint, "send", tamper)
    await a.send(b"intact")
    assert await asyncio.wait_for(b.recv(), 5) == b"intact"
    await close(a, b)


async def test_signaling_mode_over_rendezvous() -> None:
    srv = punchy.RendezvousServer("127.0.0.1", 0)
    await srv.start()
    try:
        sa = RendezvousSignaling(f"127.0.0.1:{srv.port}", "room-1")
        sb = RendezvousSignaling(f"127.0.0.1:{srv.port}", "room-1")
        a, b = await asyncio.gather(punchy.connect(sa, **BASE), punchy.connect(sb, **BASE))
        await roundtrip_ok(a, b)
        await close(a, b)
        await sa.close()
        await sb.close()
    finally:
        await srv.close()


async def test_manual_token_signaling() -> None:
    tokens: dict[str, asyncio.Future[str]] = {
        "a": asyncio.get_running_loop().create_future(),
        "b": asyncio.get_running_loop().create_future(),
    }
    sa = ManualSignaling(show=lambda t: tokens["a"].set_result(t), read=lambda: tokens["b"], wait=0.3)
    sb = ManualSignaling(show=lambda t: tokens["b"].set_result(t), read=lambda: tokens["a"], wait=0.3)
    a, b = await asyncio.gather(punchy.connect(sa, **BASE), punchy.connect(sb, **BASE))
    await roundtrip_ok(a, b)
    await close(a, b)


async def test_sweep_signaling_finds_peer_on_loopback() -> None:
    sa = SweepSignaling("room-s", port=47622, peer_port=47623, subnets=[], timeout=10)
    sb = SweepSignaling("room-s", port=47623, peer_port=47622, subnets=[], timeout=10)
    await asyncio.gather(sa.send({"t": "x", "from": "a"}), sb.send({"t": "x", "from": "b"}))
    ra, rb = await asyncio.gather(sa.recv(), sb.recv())
    assert {ra["from"], rb["from"]} == {"a", "b"}
    await sa.close()
    await sb.close()


async def test_step_by_step() -> None:
    a, b = punchy.Link(**opts()), punchy.Link(**opts())
    oa, ob = await asyncio.gather(a.generate_offer(), b.generate_offer())
    cands = a.agent.gather_local_candidates()
    assert any(c.type == "host" for c in cands)
    a.agent.accept(ob.data)
    b.agent.accept(oa.data)
    ra, rb = await asyncio.gather(a.agent.try_method("tcp-host"), b.agent.try_method("tcp-host"))
    assert ra.status == "ok" or rb.status == "ok"
    session = a.agent.link
    assert session is not None and session.path_objects()
    res = await a.agent.speed_test_all()
    assert res and res[0][1].ok
    await a.agent.abort()
    await b.agent.abort()


def test_sync_wrapper_parity() -> None:
    from punchy import sync

    pub = [m for m in dir(punchy.Link) if not m.startswith("_")]
    for name in (
        "generate_offer",
        "connect",
        "test_methods",
        "top",
        "is_connected",
        "send",
        "recv",
        "send_datagram",
        "recv_datagram",
        "events",
        "close",
        "report",
        "path",
    ):
        assert name in pub and hasattr(sync.Link, name), name
    a, b = sync.Link(**opts()), sync.Link(**opts())
    oa, ob = a.generate_offer(), b.generate_offer()
    import threading

    t = threading.Thread(target=b.connect, args=(oa.to_string(),))
    t.start()
    a.connect(ob)
    t.join(10)
    assert a.is_connected and b.is_connected
    a.send(b"sync")
    assert b.recv(timeout=5) == b"sync"
    b.send_datagram(b"d")
    assert a.recv_datagram(timeout=5) == b"d"
    a.close()
    b.close()


async def test_doctor_runs_offline(capsys: pytest.CaptureFixture[str]) -> None:
    import argparse

    from punchy import cli

    rc = await cli.doctor(argparse.Namespace(stun=None, no_public_stun=True, no_router=True, json=True))
    assert rc == 0
    assert '"nat"' in capsys.readouterr().out


async def test_chat_prints_the_same_top_5_and_pick_on_both_sides() -> None:
    from punchy import cli

    a, b = await pair(methods={"udp-host", "tcp-host", "tls"})
    await asyncio.sleep(0.3)
    la, lb = await asyncio.gather(cli.speed_report(a), cli.speed_report(b))
    for lines in (la, lb):
        assert any("top 5 methods" in x for x in lines)
        assert lines[-1].strip().startswith("picked ")
        rows = [x for x in lines if "Mbit/s" in x]
        assert 1 <= len(rows) <= 5
    assert [x for x in la if "Mbit/s" in x] == [x for x in lb if "Mbit/s" in x]
    assert la[-1].split()[1] == lb[-1].split()[1] == (a.path.method if a.path else None)
    # the table comes before the pick
    assert la.index(next(x for x in la if "top 5" in x)) < len(la) - 1
    await close(a, b)


def test_unused_imports_kept() -> None:
    assert paths_mod.HEADER_LEN == 17
