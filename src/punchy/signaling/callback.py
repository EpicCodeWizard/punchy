"""Signaling over any text channel the application already has (a WebSocket, a chat, MQTT)."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable

from .base import Message, Signaling, decode, encode


class CallbackSignaling(Signaling):
    """Wraps two coroutines: ``send_text(str)`` and ``recv_text() -> str``.

    Example with the ``websockets`` package::

        sig = CallbackSignaling(ws.send, ws.recv)
    """

    def __init__(
        self,
        send_text: Callable[[str], Awaitable[None]],
        recv_text: Callable[[], Awaitable[str | bytes]],
    ) -> None:
        self._send = send_text
        self._recv = recv_text

    async def send(self, msg: Message) -> None:
        await self._send(encode(msg))

    async def recv(self) -> Message:
        return decode(await self._recv())


class QueueSignaling(Signaling):
    """Signaling over two asyncio queues of dicts (handy for custom transports)."""

    def __init__(self, outbox: asyncio.Queue[Message], inbox: asyncio.Queue[Message]) -> None:
        self.outbox = outbox
        self.inbox = inbox

    async def send(self, msg: Message) -> None:
        await self.outbox.put(msg)

    async def recv(self) -> Message:
        return await self.inbox.get()
