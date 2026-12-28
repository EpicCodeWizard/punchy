"""In-process signaling for tests and for two links inside one program."""

from __future__ import annotations

import asyncio
import copy

from ..errors import SignalingError
from .base import Message, Signaling

_CLOSED: Message = {"t": "__closed__"}


class MemorySignaling(Signaling):
    """One end of an in-memory pair. Make both ends with :meth:`pair`."""

    def __init__(self) -> None:
        self._inbox: asyncio.Queue[Message] = asyncio.Queue()
        self._peer: MemorySignaling | None = None
        self._closed = False

    @classmethod
    def pair(cls) -> tuple[MemorySignaling, MemorySignaling]:
        """Two connected ends."""
        a, b = cls(), cls()
        a._peer, b._peer = b, a
        return a, b

    async def send(self, msg: Message) -> None:
        if self._closed or self._peer is None:
            raise SignalingError("signaling closed")
        self._peer._inbox.put_nowait(copy.deepcopy(msg))

    async def recv(self) -> Message:
        msg = await self._inbox.get()
        if msg is _CLOSED:
            self._inbox.put_nowait(_CLOSED)
            raise SignalingError("signaling closed")
        return msg

    async def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._inbox.put_nowait(_CLOSED)
            if self._peer is not None:
                self._peer._inbox.put_nowait(_CLOSED)
