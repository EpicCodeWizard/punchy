"""Speed test progress events (start, progress, done), their forwarding to the peer, and the
chat's display of them."""

from __future__ import annotations

import asyncio
import io
import subprocess
import sys
from typing import Any

import pytest

import punchy
from punchy import cli, engine
from punchy.session import SpeedProgress

from .conftest import close, pair
from .test_speed import METHODS, act_old, roles


def by_method(events: list[SpeedProgress]) -> dict[str, list[SpeedProgress]]:
    out: dict[str, list[SpeedProgress]] = {}
    for ev in events:
        out.setdefault(ev.method, []).append(ev)
    return out


def check_sequence(evs: list[SpeedProgress], first: str, second: str) -> None:
    """start, then progress (``first`` direction, then ``second``), then exactly one done."""
    assert evs[0].kind == "start"
    assert evs[-1].kind == "done"
    assert [e.kind for e in evs].count("start") == 1
    assert [e.kind for e in evs].count("done") == 1
    dirs = [e.direction for e in evs if e.kind == "progress"]
    assert dirs and dirs[0] == first and second in dirs
    # all of the first direction comes before the second
    assert dirs.index(second) > len(dirs) - 1 - dirs[::-1].index(first)
    for e in evs:
        assert 0 <= e.bytes_done <= e.bytes_total
    for d in (first, second):
        seen = [e.bytes_done for e in evs if e.kind == "progress" and e.direction == d]
        assert seen == sorted(seen)
        assert seen[0] == 0 and seen[-1] == evs[0].bytes_total
    done = evs[-1]
    assert done.ok and done.latency_ms is not None
    assert done.up_mbps is not None and done.down_mbps is not None
    assert done.throughput_mbps == min(done.up_mbps, done.down_mbps)


async def test_progress_on_the_controlling_side() -> None:
    a, b = await pair(methods=METHODS)
    await asyncio.sleep(0.3)
    ctrl, _ = roles(a, b)
    events: list[SpeedProgress] = []
    rows = await ctrl.test_methods(on_progress=events.append)
    got = by_method(events)
    assert set(got) == {r.method for r in rows}
    for m, evs in got.items():
        check_sequence(evs, "up", "down")
        assert not any(e.remote for e in evs)
        row = next(r for r in rows if r.method == m)
        assert evs[-1].throughput_mbps == row.throughput_mbps
    # the listener is gone once the call returns
    assert not ctrl.agent._progress_listeners
    await close(a, b)


async def test_progress_is_forwarded_to_the_other_side() -> None:
    a, b = await pair(methods=METHODS)
    await asyncio.sleep(0.3)
    ctrl, other = roles(a, b)
    events: list[SpeedProgress] = []
    rows = await other.test_methods(on_progress=events.append)
    got = by_method(events)
    assert set(got) == {r.method for r in rows}
    for m, evs in got.items():
        assert all(e.remote for e in evs)
        # the controlling side sends first: that is this side's down
        check_sequence(evs, "down", "up")
        row = next(r for r in rows if r.method == m)
        assert (evs[-1].up_mbps, evs[-1].down_mbps) == (row.up_mbps, row.down_mbps)
    assert ctrl.agent._peer_watching == 0
    await close(a, b)


async def test_joining_a_running_round_replays_the_events_so_far() -> None:
    a, b = await pair(methods=METHODS)
    await asyncio.sleep(0.3)
    ctrl, other = roles(a, b)
    first = asyncio.create_task(ctrl.test_methods())
    while not ctrl.agent._progress_state:
        await asyncio.sleep(0.002)
    late: list[SpeedProgress] = []
    peer_late: list[SpeedProgress] = []
    await asyncio.gather(ctrl.test_methods(on_progress=late.append), other.test_methods(on_progress=peer_late.append))
    rows = await first
    for evs in (late, peer_late):
        got = by_method(evs)
        assert set(got) == {r.method for r in rows}
        for e in got.values():
            assert e[0].kind == "start" and e[-1].kind == "done"
    await close(a, b)


async def test_a_failed_method_ends_with_a_done_event_carrying_the_error() -> None:
    a, b = await pair(methods=METHODS)
    await asyncio.sleep(0.3)
    ctrl, other = roles(a, b)
    s = ctrl.session
    orig = s.speed_push

    async def broken(path: Any, *args: Any, **kw: Any) -> tuple[int, float]:
        if path.method == "tcp-host":
            raise OSError("cable pulled")
        return await orig(path, *args, **kw)

    s.speed_push = broken  # type: ignore[method-assign]
    mine: list[SpeedProgress] = []
    theirs: list[SpeedProgress] = []
    await asyncio.gather(ctrl.test_methods(on_progress=mine.append), other.test_methods(on_progress=theirs.append))
    for evs in (by_method(mine)["tcp-host"], by_method(theirs)["tcp-host"]):
        assert evs[0].kind == "start" and evs[-1].kind == "done"
        assert [e.kind for e in evs].count("done") == 1
        assert not evs[-1].ok and evs[-1].throughput_mbps is None
        assert "cable pulled" in evs[-1].error
    assert by_method(mine)["udp-host"][-1].ok
    await close(a, b)


async def test_a_peer_without_forwarding_sends_no_progress(monkeypatch: pytest.MonkeyPatch) -> None:
    a, b = await pair(methods=METHODS)
    await asyncio.sleep(0.3)
    _, other = roles(a, b)
    monkeypatch.setattr(engine, "FEATURES", ("rtest", "treq"))  # what punchy 0.2.0 offers
    events: list[SpeedProgress] = []
    rows = await other.test_methods(on_progress=events.append)
    assert rows and not events
    await close(a, b)


async def test_older_controlling_peer_progress_comes_from_the_local_test(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(engine, "FEATURE_TIMEOUT", 0.5)
    a, b = await pair(methods={"udp-host", "tcp-host"})
    await asyncio.sleep(0.3)
    ctrl, other = roles(a, b)
    act_old(ctrl)
    events: list[SpeedProgress] = []
    await asyncio.wait_for(other.test_methods(on_progress=events.append), 30)
    for evs in by_method(events).values():
        assert evs[0].kind == "start" and evs[-1].kind == "done" and not evs[-1].remote
        assert {e.direction for e in evs if e.kind == "progress"} == {"up"}
    await close(a, b)


async def test_progress_events_are_throttled_and_callback_errors_are_contained() -> None:
    a, b = await pair(methods={"udp-host"})
    agent = a.agent
    got: list[SpeedProgress] = []

    def bad(ev: SpeedProgress) -> None:
        raise RuntimeError("listener bug")

    agent.add_progress_listener(bad)
    agent.add_progress_listener(got.append)
    agent._progress(SpeedProgress("x", "start", "up", 0, 100))
    for i in range(1, 100):
        agent._progress(SpeedProgress("x", "progress", "up", i, 100))
    agent._progress(SpeedProgress("x", "progress", "up", 100, 100))
    agent._progress(SpeedProgress("x", "done", "up", 100, 100, 1.0, 5.0, None, 5.0))
    kinds = [(e.kind, e.bytes_done) for e in got]
    assert kinds == [("start", 0), ("progress", 1), ("progress", 100), ("done", 100)]
    agent.remove_progress_listener(bad)
    agent.remove_progress_listener(got.append)
    agent.remove_progress_listener(got.append)  # removing twice is fine
    await close(a, b)


def _ev(m: str, kind: str, d: str = "up", done: int = 0, **kw: Any) -> SpeedProgress:
    return SpeedProgress(m, kind, d, done, 1 << 20, **kw)


def test_display_without_a_terminal_prints_plain_start_and_finish_lines() -> None:
    out = io.StringIO()
    with cli.SpeedDisplay(out) as d:
        assert not d.live
        d(_ev("udp-host", "start"))
        d(_ev("udp-host", "progress", "up", 1000, latency_ms=0.2))
        d(_ev("tcp-host", "start", remote=True))
        d(_ev("udp-host", "progress", "down", 5000, latency_ms=0.2, up_mbps=800.0))
        d(_ev("tcp-host", "done", error="no echo answer", remote=True))
        d(
            _ev(
                "udp-host",
                "done",
                "down",
                1 << 20,
                latency_ms=0.21,
                up_mbps=812.34,
                down_mbps=790.06,
                throughput_mbps=790.06,
            )
        )
        d(
            _ev(
                "udp-host",
                "done",
                "down",
                1 << 20,
                latency_ms=0.21,
                up_mbps=812.34,
                down_mbps=790.06,
                throughput_mbps=790.06,
            )
        )
        row = punchy.MethodSpeed("tls", 0.5, 300.0, "tcp", "tcp", "emulated", up_mbps=300.0, down_mbps=310.0)
        d.finish([row])
    text = out.getvalue()
    assert "\x1b" not in text
    assert text.splitlines() == [
        "speed testing every working method...",
        "  udp-host       started",
        "  tcp-host       started (measured by the peer)",
        "  tcp-host       failed: no echo answer",
        "  udp-host       done     0.21 ms  up  812.3 Mbit/s  down  790.1 Mbit/s",
        "  tls            done     0.50 ms  up  300.0 Mbit/s  down  310.0 Mbit/s",
    ]


def test_display_on_a_terminal_keeps_the_final_rows() -> None:
    out = io.StringIO()
    with cli.SpeedDisplay(out, live=True) as d:
        d(_ev("udp-host", "start"))
        d(_ev("udp-host", "progress", "up", 1 << 19, latency_ms=0.2))
        d(_ev("tcp-host", "start"))
        d(_ev("tcp-host", "done", error="bad [markup]"))
        d(
            _ev(
                "udp-host",
                "done",
                "down",
                1 << 20,
                latency_ms=0.21,
                up_mbps=812.3,
                down_mbps=790.1,
                throughput_mbps=790.1,
            )
        )
    text = out.getvalue()
    assert "udp-host" in text and "up 812.3  down 790.1 Mbit/s" in text
    assert "\x1b[" in text  # drawn with cursor and colour codes
    assert "failed: bad [markup]" in text


async def test_chat_speed_report_prints_live_lines_then_the_table() -> None:
    a, b = await pair(methods={"udp-host", "tcp-host"})
    await asyncio.sleep(0.3)
    oa, ob = io.StringIO(), io.StringIO()
    la, lb = await asyncio.gather(cli.speed_report(a, oa), cli.speed_report(b, ob))
    for out, lines in ((oa, la), (ob, lb)):
        text = out.getvalue()
        assert "\x1b" not in text
        for m in ("udp-host", "tcp-host"):
            assert f"  {m:<14} started" in text
            assert f"  {m:<14} done " in text
        assert lines[-1].strip().startswith("picked ")
    assert "measured by the peer" in (oa.getvalue() + ob.getvalue())
    await close(a, b)


@pytest.mark.parametrize("module", ["punchy", "punchy.cli"])
def test_importing_punchy_does_not_load_rich(module: str) -> None:
    code = f"import sys, {module}; print(sorted(m for m in sys.modules if m == 'rich' or m.startswith('rich.')))"
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True).stdout
    assert out.strip() == "[]"
