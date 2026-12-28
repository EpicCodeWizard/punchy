"""The signaling abstraction: how two peers swap the few messages a connect needs."""

from __future__ import annotations

import abc
import json
from typing import Any

from ..errors import SignalingError

Message = dict[str, Any]


class Signaling(abc.ABC):
    """A two-party message channel used only while connecting.

    Implement :meth:`send` and :meth:`recv` for any channel the two peers already share (a
    WebSocket, a chat bot, a database row, a QR code). Messages are small JSON-serializable
    dicts (about 1 KB). Order should be kept; loss is not tolerated, so lossy channels must
    retry on their own. punchy never closes a signaling object it was given.
    """

    @abc.abstractmethod
    async def send(self, msg: Message) -> None:
        """Deliver ``msg`` to the peer."""

    @abc.abstractmethod
    async def recv(self) -> Message:
        """The next message from the peer. Raise :class:`SignalingError` when it is closed."""

    async def close(self) -> None:
        """Release the channel (optional)."""

    async def __aenter__(self) -> Signaling:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.close()


def encode(msg: Message) -> str:
    return json.dumps(msg, separators=(",", ":"))


def decode(text: str | bytes) -> Message:
    try:
        v = json.loads(text)
    except (ValueError, UnicodeDecodeError) as e:
        raise SignalingError(f"bad signaling message: {e}") from e
    if not isinstance(v, dict):
        raise SignalingError("signaling message is not an object")
    return v
