"""Signaling through a punchy rendezvous server (``punchy server``)."""

from __future__ import annotations

import asyncio
import hashlib

from ..errors import SignalingError
from .base import Message, Signaling, decode, encode

DEFAULT_PORT = 7600


def room_id(room: str) -> str:
    """What the server sees instead of the room name."""
    return hashlib.sha256(b"punchy-room:" + room.encode()).hexdigest()[:32]


def parse_hostport(s: str, default_port: int = DEFAULT_PORT) -> tuple[str, int]:
    s = s.strip()
    if s.startswith("["):
        host, _, rest = s[1:].partition("]")
        return host, int(rest[1:]) if rest.startswith(":") else default_port
    if s.count(":") == 1:
        h, p = s.split(":")
        return h, int(p)
    return s, default_port


class RendezvousSignaling(Signaling):
    """Both peers join the same ``room`` on a rendezvous server, which forwards messages.

    The server only sees a hash of the room name. It can still read and alter the messages, so
    use ``Config.psk`` (for example the room name itself, if it is secret) or identities.
    Messages sent before the peer joins wait on the server.
    """

    def __init__(self, server: str, room: str, *, timeout: float = 10.0) -> None:
        self.host, self.port = parse_hostport(server)
        self.room = room
        self._timeout = timeout
        self._reader: asyncio.StreamReader | None = None
        self._writer: asyncio.StreamWriter | None = None
        self._lock = asyncio.Lock()

    async def _ensure(self) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        async with self._lock:
            if self._reader is None or self._writer is None:
                try:
                    r, w = await asyncio.wait_for(
                        asyncio.open_connection(self.host, self.port, limit=1 << 20), self._timeout
                    )
                except (OSError, asyncio.TimeoutError) as e:
                    raise SignalingError(f"cannot reach rendezvous server {self.host}:{self.port}: {e}") from e
                w.write(f"PUNCHY-SIG1 {room_id(self.room)}\n".encode())
                await w.drain()
                self._reader, self._writer = r, w
            return self._reader, self._writer

    async def send(self, msg: Message) -> None:
        _, w = await self._ensure()
        try:
            w.write(encode(msg).encode() + b"\n")
            await w.drain()
        except (OSError, RuntimeError) as e:
            raise SignalingError(f"rendezvous connection lost: {e}") from e

    async def recv(self) -> Message:
        r, _ = await self._ensure()
        while True:
            try:
                line = await r.readline()
            except (OSError, ValueError) as e:
                raise SignalingError(f"rendezvous connection lost: {e}") from e
            if not line:
                raise SignalingError("rendezvous server closed the connection")
            if line.startswith(b"ERR"):
                raise SignalingError(line.decode(errors="replace").strip())
            if line.strip():
                return decode(line)

    async def close(self) -> None:
        if self._writer is not None:
            self._writer.close()
            self._reader = self._writer = None
