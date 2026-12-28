"""Import the heavy dependencies (aioquic, zeroconf, aiortc) on a background thread.

aiortc alone can take most of a second to import. Doing that on the event loop would hold up
the offer and the first path, so a connect starts these imports early and awaits them only
where a module is first needed. One worker thread runs them in order, so two threads never
import the same packages at once.
"""

from __future__ import annotations

import asyncio
import importlib
from concurrent.futures import Future, ThreadPoolExecutor
from types import ModuleType

_pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="punchy-import")
_futures: dict[str, Future[ModuleType]] = {}


def start(*names: str) -> None:
    """Queue imports of ``names`` (in order) unless they were queued before."""
    for name in names:
        if name not in _futures:
            _futures[name] = _pool.submit(importlib.import_module, name)


async def load(name: str) -> ModuleType:
    """The module ``name``, imported on the worker thread (queued now if it was not yet)."""
    start(name)
    fut = _futures[name]
    if fut.done():
        return fut.result()
    return await asyncio.wrap_future(fut)
