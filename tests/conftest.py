from __future__ import annotations

import asyncio
from typing import Any

import pytest

import punchy

BASE: dict[str, Any] = dict(
    use_public_stun=False,
    port_mapping=False,
    timeout=8.0,
    upgrade_time=1.5,
    grace=0.0,
    retest_interval=0,
    speed_test=False,
    gather_time=0.0,
    speed_bytes=256 * 1024,
    local_ips=["127.0.0.1"],
)


def opts(**over: Any) -> dict[str, Any]:
    d = dict(BASE)
    d.update(over)
    return d


async def pair(
    a_over: dict[str, Any] | None = None, b_over: dict[str, Any] | None = None, edit_b_offer: Any = None, **over: Any
) -> tuple[punchy.Link, punchy.Link]:
    """Two links connected through an offer swap (both sides call connect at once)."""
    a = punchy.Link(**opts(**over, **(a_over or {})))
    b = punchy.Link(**opts(**over, **(b_over or {})))
    oa, ob = await asyncio.gather(a.generate_offer(), b.generate_offer())
    ob_data = ob.to_dict()
    if edit_b_offer is not None:
        edit_b_offer(ob_data)
    await asyncio.gather(a.connect(ob_data), b.connect(oa.to_string()))
    return a, b


async def wait_ok(link: punchy.Link, method: str, timeout: float = 8.0) -> punchy.MethodResult:
    loop = asyncio.get_running_loop()
    end = loop.time() + timeout
    r = link.agent.results[method]
    while r.status not in ("ok",) and loop.time() < end:
        await asyncio.sleep(0.02)
    return r


async def close(*links: punchy.Link) -> None:
    for link in links:
        await link.close()


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"
