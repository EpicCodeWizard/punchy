"""Speed tests across both peers: one decider, both directions, de-duplicated rounds and the
fallback for an older peer."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

import punchy
from punchy import engine

from .conftest import close, pair

METHODS = {"udp-host", "tcp-host", "tls"}


def roles(a: punchy.Link, b: punchy.Link) -> tuple[punchy.Link, punchy.Link]:
    """(controlling, controlled)."""
    assert a.agent.keys is not None
    return (a, b) if a.agent.keys.controlling else (b, a)


def count_rounds(link: punchy.Link, delay: float = 0.0) -> list[int]:
    calls: list[int] = []
    orig = link.agent._run_round

    async def wrapped(*args: Any) -> Any:
        calls.append(1)
        await asyncio.sleep(delay)
        return await orig(*args)

    link.agent._run_round = wrapped  # type: ignore[method-assign]
    return calls


def act_old(link: punchy.Link) -> None:
    """Make ``link`` ignore the control messages an older punchy does not know."""
    agent = link.agent
    orig = agent._on_message

    def on_message(msg: dict[str, Any]) -> None:
        if msg.get("t") in ("feat?", "spd_send", "test_req"):
            return
        orig(msg)

    agent._on_message = on_message  # type: ignore[method-assign]


def same_view(x: punchy.Link, y: punchy.Link) -> None:
    # measured rows agree; methods left out of the test sort by each side's own round trip
    tx = [r for r in x.top(10) if r.throughput_mbps is not None]
    ty = [r for r in y.top(10) if r.throughput_mbps is not None]
    assert tx
    assert [(r.method, r.throughput_mbps, r.latency_ms) for r in tx] == [
        (r.method, r.throughput_mbps, r.latency_ms) for r in ty
    ]
    assert x.path is not None and y.path is not None
    assert x.path.method == y.path.method


async def test_both_sides_call_test_methods_at_once() -> None:
    a, b = await pair(methods=METHODS)
    await asyncio.sleep(0.3)
    ctrl, _ = roles(a, b)
    rounds = count_rounds(ctrl)
    ra, rb = await asyncio.gather(a.test_methods(), b.test_methods())
    assert len(rounds) == 1
    assert [r.method for r in ra] == [r.method for r in rb]
    assert {r.method for r in ra} >= METHODS
    for x, y in zip(ra, rb):
        assert x.throughput_mbps == y.throughput_mbps
        assert x.latency_ms == y.latency_ms
        # each side's up is the other's down
        assert x.up_mbps == y.down_mbps and x.down_mbps == y.up_mbps
    await asyncio.sleep(0.1)
    same_view(a, b)
    await close(a, b)


async def test_controlled_side_asks_the_controlling_side() -> None:
    a, b = await pair(methods=METHODS)
    await asyncio.sleep(0.3)
    ctrl, other = roles(a, b)
    rounds = count_rounds(ctrl)
    measured_here: list[int] = []
    orig = other.agent.speed_test_all

    async def spy(*args: Any, **kw: Any) -> Any:
        measured_here.append(1)
        return await orig(*args, **kw)

    other.agent.speed_test_all = spy  # type: ignore[method-assign]
    rows = await other.test_methods(methods=["tcp-host", "udp-host"], nbytes=128 * 1024)
    assert len(rounds) == 1 and not measured_here
    assert {r.method for r in rows} == {"tcp-host", "udp-host"}
    for r in rows:
        assert r.up_mbps is not None and r.down_mbps is not None
        assert r.throughput_mbps == min(r.up_mbps, r.down_mbps)
    same_view(a, b)
    await close(a, b)


async def test_a_running_round_is_joined_not_repeated() -> None:
    a, b = await pair(methods=METHODS)
    await asyncio.sleep(0.3)
    ctrl, other = roles(a, b)
    rounds = count_rounds(ctrl, delay=0.5)
    first = asyncio.create_task(ctrl.test_methods())
    while ctrl.agent._round is None:
        await asyncio.sleep(0.005)
    assert not ctrl.agent._round.done()
    rest = await asyncio.gather(ctrl.test_methods(), other.test_methods(), other.test_methods())
    r0 = await first
    assert len(rounds) == 1
    for rows in rest:
        assert [r.method for r in rows] == [r.method for r in r0]
        assert [r.throughput_mbps for r in rows] == [r.throughput_mbps for r in r0]
    # a later call starts a new round
    await ctrl.test_methods(methods=["tcp-host"])
    assert len(rounds) == 2
    await close(a, b)


async def test_ranked_by_the_slower_direction() -> None:
    a, b = await pair(methods=METHODS)
    await asyncio.sleep(0.3)
    ctrl, other = roles(a, b)
    orig = ctrl.agent._reverse_test

    async def slow_back(p: Any, nbytes: int, timeout: float = 15.0, **kw: Any) -> tuple[float | None, str]:
        down, err = await orig(p, nbytes, timeout, **kw)
        return (0.001, "") if p.method == "tcp-host" else (down, err)

    ctrl.agent._reverse_test = slow_back  # type: ignore[method-assign]
    rows = await ctrl.test_methods()
    tcp = next(r for r in rows if r.method == "tcp-host")
    assert tcp.down_mbps == 0.001 and tcp.up_mbps is not None and tcp.up_mbps > 1
    assert tcp.throughput_mbps == 0.001
    good = [r for r in rows if r.throughput_mbps is not None]
    assert good[-1].method == "tcp-host"
    assert ctrl.path is not None and ctrl.path.method != "tcp-host"
    await asyncio.sleep(0.2)
    peer_tcp = next(r for r in other.top(10) if r.method == "tcp-host")
    assert peer_tcp.throughput_mbps == 0.001 and peer_tcp.up_mbps == 0.001
    same_view(a, b)
    await close(a, b)


async def test_older_controlled_peer_gets_the_one_direction_test(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(engine, "FEATURE_TIMEOUT", 0.5)
    a, b = await pair(methods=METHODS)
    await asyncio.sleep(0.3)
    ctrl, other = roles(a, b)
    act_old(other)
    rows = await asyncio.wait_for(ctrl.test_methods(), 30)
    good = [r for r in rows if r.throughput_mbps is not None]
    assert good
    for r in good:
        assert r.down_mbps is None and r.throughput_mbps == r.up_mbps
    assert ctrl.agent.peer_features == set()
    await asyncio.sleep(0.2)
    same_view(a, b)
    await close(a, b)


async def test_older_controlling_peer_falls_back_to_a_local_test(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(engine, "FEATURE_TIMEOUT", 0.5)
    a, b = await pair(methods=METHODS)
    await asyncio.sleep(0.3)
    ctrl, other = roles(a, b)
    act_old(ctrl)
    rows = await asyncio.wait_for(other.test_methods(), 30)
    assert [r for r in rows if r.throughput_mbps is not None]
    assert all(r.down_mbps is None for r in rows)
    await asyncio.sleep(0.2)
    same_view(a, b)
    await close(a, b)


async def test_request_without_an_answer_raises() -> None:
    a, b = await pair(methods={"udp-host", "tcp-host"})
    await asyncio.sleep(0.3)
    ctrl, other = roles(a, b)
    orig = ctrl.agent._on_message

    def drop_requests(msg: dict[str, Any]) -> None:
        if msg.get("t") != "test_req":
            orig(msg)

    ctrl.agent._on_message = drop_requests  # type: ignore[method-assign]
    with pytest.raises(punchy.PunchyError, match="no speed test result"):
        await other.test_methods(timeout=1.0)
    await close(a, b)
