"""Plug-in byte-stream transports (any ordered, reliable byte pipe you can open to the peer).

A transport only has to move bytes in order between the two peers. punchy runs its usual
handshake and record encryption on top (the same as on TCP), so a transport needs no crypto
of its own and the link can fail over between it and any IP path.
"""

from __future__ import annotations

import abc
import asyncio
from typing import Any, Protocol

from .paths import TcpPath


class Pipe(Protocol):
    """An ordered, reliable byte pipe to the peer."""

    def write(self, data: bytes) -> None: ...

    async def read(self) -> bytes:
        """The next bytes; ``b""`` at end of stream."""
        ...

    def close(self) -> None: ...


class ByteTransport(abc.ABC):
    """Base class for an extra transport, passed in ``Config.transports``.

    The connect calls :meth:`prepare` before sending its first signaling message (start
    listening or advertising there and return what the peer needs to find you), then
    :meth:`open` once both sides' info is known. Exactly one side is ``controlling``; it
    should act as the client (central, dialer) and the other side as the server.
    """

    method: str = "custom"
    """The method name shown in reports."""
    kind: str = "stream"
    """The path's transport label (``ble``, ``bt``, ``tcp``)."""

    async def prepare(self) -> dict[str, Any]:
        """Start listening or advertising; return info for the peer (JSON-serializable)."""
        return {}

    @abc.abstractmethod
    async def open(self, controlling: bool, peer_info: dict[str, Any] | None) -> Pipe | None:
        """Connect to (or accept) the peer. None or an exception: this transport failed."""

    async def close(self) -> None:
        """Stop listening or advertising."""


class QueuePipe:
    """A :class:`Pipe` fed from callbacks: call :meth:`feed` with received bytes."""

    def __init__(self, send: Any, on_close: Any = None) -> None:
        self._send = send
        self._on_close = on_close
        self._q: asyncio.Queue[bytes] = asyncio.Queue()
        self.closed = False

    def feed(self, data: bytes) -> None:
        if not self.closed:
            self._q.put_nowait(bytes(data))

    def feed_eof(self) -> None:
        self._q.put_nowait(b"")

    def write(self, data: bytes) -> None:
        if not self.closed:
            self._send(data)

    async def read(self) -> bytes:
        return await self._q.get()

    def close(self) -> None:
        if not self.closed:
            self.closed = True
            self._q.put_nowait(b"")
            if self._on_close is not None:
                self._on_close()


class _PipeTransport(asyncio.Transport):
    def __init__(self, pipe: Pipe, label: str) -> None:
        super().__init__()
        self._pipe = pipe
        self._closing = False
        self._label = label

    def write(self, data: bytes | bytearray | memoryview) -> None:
        if not self._closing:
            self._pipe.write(bytes(data))

    def close(self) -> None:
        if not self._closing:
            self._closing = True
            self._pipe.close()

    def is_closing(self) -> bool:
        return self._closing

    def get_extra_info(self, name: str, default: Any = None) -> Any:
        if name == "peername":
            return (self._label, 0)
        if name == "sockname":
            return ("local", 0)
        return default

    def set_write_buffer_limits(self, high: int | None = None, low: int | None = None) -> None:
        pass

    def get_write_buffer_size(self) -> int:
        return 0


def attach_pipe(path: TcpPath, pipe: Pipe, label: str) -> asyncio.Task[None]:
    """Run punchy's stream protocol (``path``) over ``pipe``."""
    path.connection_made(_PipeTransport(pipe, label))

    async def pump() -> None:
        exc: Exception | None = None
        try:
            while True:
                data = await pipe.read()
                if not data:
                    break
                path.data_received(data)
        except Exception as e:
            exc = e
        path.connection_lost(exc)

    return asyncio.get_running_loop().create_task(pump())


class StreamPipe:
    """A :class:`Pipe` over an asyncio ``(reader, writer)`` pair."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.reader = reader
        self.writer = writer

    def write(self, data: bytes) -> None:
        if not self.writer.is_closing():
            self.writer.write(data)

    async def read(self) -> bytes:
        try:
            return await self.reader.read(1 << 16)
        except (OSError, ConnectionError):
            return b""

    def close(self) -> None:
        self.writer.close()
