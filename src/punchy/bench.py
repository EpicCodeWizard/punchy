"""Loopback benchmark: connect time per method, latency and throughput (``punchy bench``).

Both peers run in one process on 127.0.0.1 (``::1`` for the IPv6 methods), so the numbers
measure punchy's own overhead (Python, crypto, the ARQ), not a network.
"""

from __future__ import annotations

import asyncio
import json
import os
import statistics
import time
from typing import Any

from .link import Link

CONNECT_METHODS = [
    "udp-host",
    "tcp-host",
    "udp-ipv6",
    "tcp-ipv6",
    "bcast",
    "dbcast",
    "mcast4",
    "tfo",
    "tls",
    "http",
    "https",
    "ws",
    "wss",
    "ssdp",
    "wsd",
    "mdnsname",
    "bonjour",
    "llmnr",
    "netbios",
    "quic",
    "webrtc",
    "relay",
]


def _cfg(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = dict(
        use_public_stun=False,
        port_mapping=False,
        timeout=8.0,
        upgrade_time=1.0,
        grace=0.0,
        retest_interval=0,
        speed_test=False,
        local_ips=["127.0.0.1", "::1"],
        gather_time=0.0,
    )
    base.update(over)
    return base


async def pair(**over: Any) -> tuple[Link, Link, float]:
    """Two connected links; the race time in seconds (offers already built)."""
    a, b = Link(**_cfg(**over)), Link(**_cfg(**over))
    oa, ob = await asyncio.gather(a.generate_offer(), b.generate_offer())
    t = time.perf_counter()
    await asyncio.gather(a.connect(ob), b.connect(oa))
    return a, b, time.perf_counter() - t


async def connect_times(methods: list[str]) -> list[dict[str, Any]]:
    from .server import RelayServer

    rows = []
    for m in methods:
        extra: dict[str, Any] = {}
        relay = None
        if m == "relay":
            relay = RelayServer("127.0.0.1", 0)
            await relay.start()
            extra["relays"] = [f"punchy://127.0.0.1:{relay.port}"]
        if m == "quic":
            extra["quic"] = True
            extra["methods"] = {"udp-host", "quic"}
        elif m == "webrtc":
            extra["webrtc"] = True
            extra["methods"] = {"udp-host", "webrtc"}
        else:
            extra["methods"] = {m}
        try:
            a, b, dt = await pair(**extra)
            if m in ("quic", "webrtc"):
                t = time.perf_counter()
                while a.agent.results[m].status == "pending" and time.perf_counter() - t < 10:
                    await asyncio.sleep(0.01)
                r = a.agent.results[m]
                ms = r.ms
                ok = r.status == "ok"
            else:
                ms, ok = dt * 1000, True
            rows.append(
                {
                    "method": m,
                    "ok": ok,
                    "connect_ms": round(ms, 1) if ms else None,
                    "rtt_ms": a.agent.results[m].rtt_ms,
                    "detail": a.agent.results[m].detail,
                }
            )
            await a.close()
            await b.close()
        except Exception as e:
            rows.append({"method": m, "ok": False, "connect_ms": None, "detail": str(e)[:120]})
        if relay is not None:
            await relay.close()
    return rows


async def latency(method: str, n: int = 1000, **over: Any) -> dict[str, Any]:
    a, b, _ = await pair(methods={method}, **over)

    async def echo() -> None:
        while True:
            try:
                await b.send(await b.recv())
            except Exception:
                return

    task = asyncio.create_task(echo())
    rtts = []
    msg = b"x" * 64
    for _ in range(50):
        await a.send(msg)
        await a.recv()
    for _ in range(n):
        t = time.perf_counter()
        await a.send(msg)
        await a.recv()
        rtts.append(time.perf_counter() - t)
    task.cancel()
    await a.close()
    await b.close()
    rtts.sort()
    return {
        "method": method,
        "median_us": round(statistics.median(rtts) * 1e6, 1),
        "p99_us": round(rtts[int(len(rtts) * 0.99) - 1] * 1e6, 1),
    }


async def throughput(method: str, nbytes: int, **over: Any) -> dict[str, Any]:
    if method in ("quic",):
        a, b, _ = await pair(methods={"udp-host", "quic"}, quic=True, **over)
        t = time.perf_counter()
        while time.perf_counter() - t < 10 and not all(
            any(p.method == "quic" for p in x.session.path_objects()) for x in (a, b)
        ):
            await asyncio.sleep(0.01)
        a.session.use_path("quic")
        b.session.use_path("quic")
    else:
        a, b, _ = await pair(methods={method}, **over)
    s = await a.open_stream()
    chunk = os.urandom(256 * 1024)

    async def reader() -> int:
        s2 = await b.accept_stream()
        n = 0
        while True:
            d = await s2.read()
            if not d:
                return n
            n += len(d)

    task = asyncio.create_task(reader())
    t = time.perf_counter()
    sent = 0
    while sent < nbytes:
        await s.write(chunk)
        sent += len(chunk)
    await s.close()
    got = await task
    dt = time.perf_counter() - t
    path = a.path
    await a.close()
    await b.close()
    return {
        "method": method,
        "MB_s": round(got / dt / 1e6, 1),
        "Mbit_s": round(got * 8 / dt / 1e6, 1),
        "bytes": got,
        "path": str(path),
        **{k: v for k, v in over.items() if k in ("cipher", "congestion")},
    }


async def messages(method: str, n: int = 20000, size: int = 100) -> dict[str, Any]:
    a, b, _ = await pair(methods={method})
    msg = b"m" * size

    async def rx() -> None:
        for _ in range(n):
            await b.recv()

    task = asyncio.create_task(rx())
    t = time.perf_counter()
    for _ in range(n):
        await a.send(msg)
    await task
    dt = time.perf_counter() - t
    await a.close()
    await b.close()
    return {"method": method, "msgs_per_s": round(n / dt), "size": size}


async def run(args: Any) -> dict[str, Any]:
    nbytes = (8 << 20) if getattr(args, "quick", False) else int(getattr(args, "bytes", 32 << 20))
    out: dict[str, Any] = {}

    def show(title: str, rows: list[dict[str, Any]]) -> None:
        if getattr(args, "json", False):
            return
        print(f"\n{title}")
        for r in rows:
            print("  " + "  ".join(f"{k}={v}" for k, v in r.items()))

    out["connect"] = await connect_times(CONNECT_METHODS)
    show("connect time per method (race start to first path, loopback)", out["connect"])
    out["latency"] = [
        await latency(m, 500 if getattr(args, "quick", False) else 2000) for m in ("tcp-host", "udp-host")
    ]
    show("message round trip, 64 bytes", out["latency"])
    tp = []
    for m, over in (
        ("tcp-host", {}),
        ("tcp-host", {"cipher": "aesgcm"}),
        ("udp-host", {}),
        ("udp-host", {"congestion": "fixed"}),
        ("udp-host", {"congestion": "cubic"}),
        ("tls", {}),
        ("ws", {}),
        ("quic", {}),
    ):
        size = nbytes if m.startswith("tcp") or m in ("tls", "ws") else nbytes // 4
        runs = []
        for _ in range(max(1, int(getattr(args, "repeat", 3)))):
            try:
                runs.append(await throughput(m, size, **over))
            except Exception as e:
                runs.append({"method": m, "error": str(e)[:100], **over})
        good = sorted((r for r in runs if "Mbit_s" in r), key=lambda r: r["Mbit_s"])
        if good:
            row = dict(good[len(good) // 2])
            row["runs_Mbit_s"] = [r["Mbit_s"] for r in good]
            tp.append(row)
        else:
            tp.append(runs[-1])
    out["throughput"] = tp
    show("stream throughput", tp)
    out["messages"] = [
        await messages(m, 5000 if getattr(args, "quick", False) else 20000) for m in ("tcp-host", "udp-host")
    ]
    show("small messages (100 bytes), one direction", out["messages"])
    if getattr(args, "json", False):
        print(json.dumps(out, indent=2))
    return out
