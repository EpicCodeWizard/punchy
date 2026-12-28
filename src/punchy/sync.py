"""A blocking wrapper around :class:`punchy.Link` for code without an event loop.

::

    from punchy.sync import Link

    link = Link(use_public_stun=True)
    offer = link.generate_offer()
    link.connect(their_offer_string)
    link.test_methods()
    print(link.top(5))
    link.send(b"hello")
    print(link.recv(timeout=5))
    link.close()

Each wrapper runs its own event loop on a background thread; every method blocks until the
async one finishes.
"""

from __future__ import annotations

import asyncio
import threading
from collections.abc import Awaitable, Callable, Iterable, Iterator
from typing import Any, TypeVar

from . import link as _link
from .config import Config
from .errors import LinkClosed
from .link import LinkEvent, MethodSpeed, Offer
from .methods import MethodResult
from .session import PathInfo, SpeedProgress

T = TypeVar("T")


class _Loop:
    def __init__(self) -> None:
        self.loop = asyncio.new_event_loop()
        self.thread = threading.Thread(target=self.loop.run_forever, name="punchy-sync", daemon=True)
        self.thread.start()

    def run(self, aw: Awaitable[T], timeout: float | None = None) -> T:
        async def wrap() -> T:
            return await aw

        fut = asyncio.run_coroutine_threadsafe(wrap(), self.loop)
        try:
            return fut.result(timeout)
        except TimeoutError:
            fut.cancel()
            raise

    def stop(self) -> None:
        if self.loop.is_running():
            self.loop.call_soon_threadsafe(self.loop.stop)
        self.thread.join(timeout=5)
        if not self.loop.is_running():
            self.loop.close()


class Link:
    """The blocking twin of :class:`punchy.Link`; same options, same methods."""

    def __init__(self, config: Config | None = None, **options: Any) -> None:
        self._rt = _Loop()

        async def make() -> _link.Link:
            return _link.Link(config, **options)

        self._link = self._rt.run(make())

    @property
    def aio(self) -> _link.Link:
        """The underlying async :class:`punchy.Link` (use it only from its loop)."""
        return self._link

    def generate_offer(self, wait: float | None = None) -> Offer:
        return self._rt.run(self._link.generate_offer(wait))

    def connect(self, remote_offer: Offer | str | dict[str, Any], *, methods: Iterable[str] | None = None) -> None:
        self._rt.run(self._link.connect(remote_offer, methods=methods))

    def test_methods(
        self,
        methods: Iterable[str] | None = None,
        *,
        nbytes: int | None = None,
        timeout: float | None = None,
        on_progress: Callable[[SpeedProgress], Any] | None = None,
    ) -> list[MethodSpeed]:
        """``on_progress`` runs on the link's event loop thread."""
        return self._rt.run(self._link.test_methods(methods, nbytes=nbytes, timeout=timeout, on_progress=on_progress))

    def top(self, n: int = 5) -> list[MethodSpeed]:
        return self._link.top(n)

    @property
    def is_connected(self) -> bool:
        return self._link.is_connected

    @property
    def path(self) -> PathInfo | None:
        return self._link.path

    @property
    def report(self) -> list[MethodResult]:
        return self._link.report

    @property
    def sas(self) -> str:
        return self._link.sas

    def send(self, data: bytes, timeout: float | None = None) -> None:
        self._rt.run(self._link.send(data), timeout)

    def recv(self, timeout: float | None = None) -> bytes:
        """The next message; raises ``TimeoutError`` after ``timeout`` seconds."""
        return self._rt.run(self._link.recv(), timeout)

    def send_datagram(self, data: bytes) -> None:
        self._rt.run(self._link.send_datagram(data))

    def recv_datagram(self, timeout: float | None = None) -> bytes:
        return self._rt.run(self._link.recv_datagram(), timeout)

    def __iter__(self) -> Iterator[bytes]:
        while True:
            try:
                yield self.recv()
            except LinkClosed:
                return

    def on_message(self, fn: Callable[[bytes], Any]) -> Callable[[bytes], Any]:
        """Call ``fn(data)`` for every message (on the link's background thread)."""
        return self._link.on_message(fn)

    def on_datagram(self, fn: Callable[[bytes], Any]) -> Callable[[bytes], Any]:
        return self._link.on_datagram(fn)

    def events(self, timeout: float | None = None) -> Iterator[LinkEvent]:
        """Path changes, disconnects and reconnects, as they happen."""
        agen = self._link.events()
        while True:
            try:
                yield self._rt.run(agen.__anext__(), timeout)
            except StopAsyncIteration:
                return

    def close(self) -> None:
        try:
            self._rt.run(self._link.close(), 10)
        finally:
            self._rt.stop()

    def __enter__(self) -> Link:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
