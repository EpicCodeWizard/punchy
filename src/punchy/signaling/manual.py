"""Copy-paste signaling: each side prints one token, the user carries it to the other side."""

from __future__ import annotations

import asyncio
import base64
import inspect
import json
import sys
import zlib
from collections.abc import Awaitable, Callable
from typing import Any

from ..errors import SignalingError
from .base import Message, Signaling

PREFIX = "pn1."


def encode_token(messages: list[Message]) -> str:
    """Pack messages into one short text token (compressed, URL-safe base64)."""
    raw = json.dumps(messages, separators=(",", ":")).encode()
    return PREFIX + base64.urlsafe_b64encode(zlib.compress(raw, 9)).decode().rstrip("=")


def decode_token(token: str) -> list[Message]:
    """The messages inside a token from :func:`encode_token`."""
    t = "".join(token.split())
    if not t.startswith(PREFIX):
        raise SignalingError("not a punchy token")
    body = t[len(PREFIX) :]
    try:
        raw = zlib.decompress(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
        v = json.loads(raw)
    except (ValueError, zlib.error) as e:
        raise SignalingError(f"bad token: {e}") from e
    if not isinstance(v, list) or not all(isinstance(m, dict) for m in v):
        raise SignalingError("bad token contents")
    return v


async def _default_show(token: str) -> None:
    print(f"\nYour token (give it to the other side):\n\n{token}\n", file=sys.stderr, flush=True)


async def _default_read() -> str:
    loop = asyncio.get_running_loop()
    print("Paste the other side's token and press Enter:", file=sys.stderr, flush=True)
    return await loop.run_in_executor(None, sys.stdin.readline)


class ManualSignaling(Signaling):
    """Signaling by hand, for peers with no shared channel at all.

    The connect's messages are collected until the end-of-candidates message (or ``wait``
    seconds), then ``show(token)`` is called once; ``read()`` must return the peer's token.
    Defaults print to stderr and read a line from stdin. Swap them for a QR code, a chat
    message or :mod:`punchy.extras.acoustic`. Late candidates are not exchanged, so the
    connect relies on what was gathered within ``wait``.
    """

    def __init__(
        self,
        show: Callable[[str], Awaitable[Any] | Any] | None = None,
        read: Callable[[], Awaitable[str] | str] | None = None,
        *,
        wait: float = 3.0,
    ) -> None:
        self._show = show or _default_show
        self._read = read or _default_read
        self._wait = wait
        self._out: list[Message] = []
        self._shown = asyncio.Event()
        self._inbox: list[Message] = []
        self._got = False
        self._timer: asyncio.TimerHandle | None = None
        self.token: str | None = None

    async def send(self, msg: Message) -> None:
        if self._shown.is_set():
            return
        self._out.append(msg)
        if self._timer is None:
            loop = asyncio.get_running_loop()
            self._timer = loop.call_later(self._wait, lambda: loop.create_task(self._emit()))
        if msg.get("t") == "end":
            await self._emit()

    async def _emit(self) -> None:
        if self._shown.is_set():
            return
        self._shown.set()
        if self._timer is not None:
            self._timer.cancel()
        self.token = encode_token(self._out)
        r = self._show(self.token)
        if asyncio.iscoroutine(r):
            await r

    async def recv(self) -> Message:
        if not self._got:
            await self._shown.wait()
            r = self._read()
            text = await r if inspect.isawaitable(r) else r
            self._inbox = decode_token(str(text))
            self._got = True
        if not self._inbox:
            await asyncio.Event().wait()  # nothing more will ever come
        return self._inbox.pop(0)
