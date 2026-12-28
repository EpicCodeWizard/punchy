"""TCP wrappers: plain, TLS, HTTP Upgrade and WebSocket, plus TCP Fast Open.

One plain TCP listener and one TLS listener serve every wrapper: the first bytes tell them
apart (``PNCH`` is punchy's own preface, ``GET`` an HTTP request asking to upgrade to
``punchy`` or to ``websocket``). The point of the wrappers is middleboxes: a network that
passes only TLS, or only HTTP, or only WebSocket still gets a path. Inside every wrapper the
same punchy record protocol runs, so the encryption and authentication do not depend on them.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import os
import socket
import struct
import sys
from collections.abc import Callable
from typing import Any

from .paths import TcpPath
from .transport import attach_pipe

WS_GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
MAX_HEAD = 8192

MakePath = Callable[[str], TcpPath]
OnPath = Callable[[TcpPath, str], None]


def _headers(head: bytes) -> tuple[str, dict[str, str]]:
    lines = head.decode("latin-1").split("\r\n")
    hdr: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            hdr[k.strip().lower()] = v.strip()
    return lines[0], hdr


def ws_accept(key: str) -> str:
    return base64.b64encode(hashlib.sha1(key.encode() + WS_GUID).digest()).decode()


def _mask(data: bytes, key: bytes) -> bytes:
    n = len(data)
    if not n:
        return b""
    k = (key * (n // 4 + 1))[:n]
    return (int.from_bytes(data, "little") ^ int.from_bytes(k, "little")).to_bytes(n, "little")


class WsPipe:
    """A byte pipe over WebSocket binary messages (RFC 6455), on an existing transport."""

    def __init__(self, transport: asyncio.Transport, client: bool) -> None:
        self.t = transport
        self.client = client
        self._q: asyncio.Queue[bytes] = asyncio.Queue()
        self._buf = bytearray()
        self.closed = False

    def feed(self, data: bytes) -> None:
        buf = self._buf
        buf += data
        while len(buf) >= 2:
            b0, b1 = buf[0], buf[1]
            op = b0 & 0x0F
            ln = b1 & 0x7F
            off = 2
            if ln == 126:
                if len(buf) < 4:
                    return
                ln = struct.unpack_from("!H", buf, 2)[0]
                off = 4
            elif ln == 127:
                if len(buf) < 10:
                    return
                ln = struct.unpack_from("!Q", buf, 2)[0]
                off = 10
            key = b""
            if b1 & 0x80:
                if len(buf) < off + 4:
                    return
                key = bytes(buf[off : off + 4])
                off += 4
            if len(buf) < off + ln:
                return
            payload = bytes(buf[off : off + ln])
            del buf[: off + ln]
            if key:
                payload = _mask(payload, key)
            if op in (0, 1, 2):
                if payload:
                    self._q.put_nowait(payload)
            elif op == 8:
                self._q.put_nowait(b"")
                return
            elif op == 9:
                self._send(0xA, payload)

    def feed_eof(self) -> None:
        self._q.put_nowait(b"")

    def _send(self, op: int, data: bytes) -> None:
        n = len(data)
        head = bytes([0x80 | op])
        mbit = 0x80 if self.client else 0
        if n < 126:
            head += bytes([mbit | n])
        elif n < 65536:
            head += bytes([mbit | 126]) + struct.pack("!H", n)
        else:
            head += bytes([mbit | 127]) + struct.pack("!Q", n)
        if self.client:
            key = os.urandom(4)
            self.t.write(head + key + _mask(data, key))
        else:
            self.t.write(head + data)

    def write(self, data: bytes) -> None:
        if not self.closed and not self.t.is_closing():
            self._send(0x2, data)

    async def read(self) -> bytes:
        return await self._q.get()

    def close(self) -> None:
        if not self.closed:
            self.closed = True
            try:
                self._send(0x8, b"")
            except Exception:
                pass
            self.t.close()


class _Feeder(asyncio.Protocol):
    def __init__(self, pipe: WsPipe) -> None:
        self.pipe = pipe

    def data_received(self, data: bytes) -> None:
        self.pipe.feed(data)

    def connection_lost(self, exc: Exception | None) -> None:
        self.pipe.feed_eof()


def _hand_over(transport: asyncio.Transport, path: TcpPath, rest: bytes) -> None:
    transport.set_protocol(path)
    path.connection_made(transport)
    if rest:
        path.data_received(rest)


def _ws_over(transport: asyncio.Transport, path: TcpPath, rest: bytes, client: bool, label: str) -> None:
    pipe = WsPipe(transport, client)
    transport.set_protocol(_Feeder(pipe))
    if rest:
        pipe.feed(rest)
    attach_pipe(path, pipe, label)


class SniffProtocol(asyncio.Protocol):
    """Listener protocol: picks punchy, HTTP Upgrade or WebSocket from the first bytes."""

    def __init__(self, make_path: MakePath, on_path: OnPath, tls: bool) -> None:
        self.make_path = make_path
        self.on_path = on_path
        self.tls = tls
        self.t: asyncio.Transport | None = None
        self.buf = bytearray()
        self.done = False

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.t = transport  # type: ignore[assignment]

    def data_received(self, data: bytes) -> None:
        if self.done:
            return
        self.buf += data
        t = self.t
        assert t is not None
        if len(self.buf) < 4:
            return
        head = bytes(self.buf[:4])
        if head == b"PNCH":
            self.done = True
            method = "tls" if self.tls else "tcp-inbound"
            path = self.make_path(method)
            _hand_over(t, path, bytes(self.buf))
            self.on_path(path, method)
            return
        if head != b"GET ":
            self.done = True
            t.close()
            return
        end = self.buf.find(b"\r\n\r\n")
        if end < 0:
            if len(self.buf) > MAX_HEAD:
                self.done = True
                t.close()
            return
        self.done = True
        _line, hdr = _headers(bytes(self.buf[:end]))
        rest = bytes(self.buf[end + 4 :])
        upgrade = hdr.get("upgrade", "").lower()
        if upgrade == "websocket" and "sec-websocket-key" in hdr:
            t.write(
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                + f"Sec-WebSocket-Accept: {ws_accept(hdr['sec-websocket-key'])}\r\n\r\n".encode()
            )
            method = "wss" if self.tls else "ws"
            path = self.make_path(method)
            _ws_over(t, path, rest, False, method)
            self.on_path(path, method)
        elif upgrade == "punchy":
            t.write(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: punchy\r\nConnection: Upgrade\r\n\r\n")
            method = "https" if self.tls else "http"
            path = self.make_path(method)
            _hand_over(t, path, rest)
            self.on_path(path, method)
        else:
            t.write(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            t.close()

    def connection_lost(self, exc: Exception | None) -> None:
        self.done = True


class _ClientUpgrade(asyncio.Protocol):
    def __init__(self, request: bytes) -> None:
        self.request = request
        self.buf = bytearray()
        self.t: asyncio.Transport | None = None
        self.result: asyncio.Future[tuple[asyncio.Transport, bytes]] = asyncio.get_running_loop().create_future()
        self.extra = bytearray()
        """Bytes that arrive after the answer and before the hand-over (the peer's preface)."""

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.t = transport  # type: ignore[assignment]
        transport.write(self.request)  # type: ignore[attr-defined]

    def data_received(self, data: bytes) -> None:
        if self.result.done():
            self.extra += data
            return
        self.buf += data
        end = self.buf.find(b"\r\n\r\n")
        if end < 0:
            if len(self.buf) > MAX_HEAD:
                self.result.set_exception(OSError("HTTP answer too long"))
            return
        line, _ = _headers(bytes(self.buf[:end]))
        if " 101 " not in line + " ":
            self.result.set_exception(OSError(f"HTTP upgrade refused: {line[:80]}"))
            return
        assert self.t is not None
        self.result.set_result((self.t, bytes(self.buf[end + 4 :])))

    def connection_lost(self, exc: Exception | None) -> None:
        if not self.result.done():
            self.result.set_exception(OSError("connection closed during the HTTP upgrade"))


def tfo_socket(family: int) -> tuple[socket.socket, bool]:
    """A client socket with TCP Fast Open switched on where the OS allows it."""
    s = socket.socket(family, socket.SOCK_STREAM)
    s.setblocking(False)
    ok = False
    try:
        if sys.platform == "win32":
            s.setsockopt(socket.IPPROTO_TCP, 15, 1)  # TCP_FASTOPEN, honoured by ConnectEx
            ok = True
        elif sys.platform.startswith("linux"):
            s.setsockopt(socket.IPPROTO_TCP, getattr(socket, "TCP_FASTOPEN_CONNECT", 30), 1)
            ok = True
    except OSError:
        ok = False
    return s, ok


def enable_tfo_listener(sock: socket.socket) -> bool:
    """Let a listening socket accept TCP Fast Open (best effort)."""
    try:
        if sys.platform == "win32":
            sock.setsockopt(socket.IPPROTO_TCP, 15, 1)
        else:
            sock.setsockopt(socket.IPPROTO_TCP, getattr(socket, "TCP_FASTOPEN", 23), 16)
        return True
    except OSError:
        return False


async def _connected_socket(addr: Any, timeout: float, tfo: bool = False) -> socket.socket:
    loop = asyncio.get_running_loop()
    fam = socket.AF_INET6 if ":" in str(addr[0]) else socket.AF_INET
    if tfo:
        s, _ = tfo_socket(fam)
    else:
        s = socket.socket(fam, socket.SOCK_STREAM)
        s.setblocking(False)
    try:
        await asyncio.wait_for(loop.sock_connect(s, addr), timeout)
    except BaseException:
        s.close()
        raise
    return s


async def dial(
    addr: Any,
    wrapper: str,
    make_path: MakePath,
    method: str,
    *,
    tls: Any = None,
    timeout: float = 4.0,
) -> TcpPath:
    """Connect to ``addr`` with ``wrapper`` (``raw``, ``tfo``, ``http``, ``ws``) over plain TCP
    or, with ``tls`` (an SSL context), over TLS. Returns the path once the TCP and wrapper
    handshakes are done; the caller then waits for ``path.ready``."""
    loop = asyncio.get_running_loop()
    host, port = str(addr[0]), int(addr[1])
    sock = await _connected_socket(addr, timeout, tfo=wrapper == "tfo")
    kw: dict[str, Any] = {"sock": sock}
    if tls is not None:
        kw.update(ssl=tls, server_hostname="punchy", ssl_handshake_timeout=timeout)
    try:
        if wrapper in ("raw", "tfo"):
            _, path = await asyncio.wait_for(loop.create_connection(lambda: make_path(method), **kw), timeout)
            return path
        hostname = f"[{host}]" if ":" in host else host
        if wrapper == "http":
            req = f"GET /punchy HTTP/1.1\r\nHost: {hostname}:{port}\r\nUpgrade: punchy\r\nConnection: Upgrade\r\n\r\n".encode()
        elif wrapper == "ws":
            key = base64.b64encode(os.urandom(16)).decode()
            req = (
                f"GET /punchy HTTP/1.1\r\nHost: {hostname}:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
            ).encode()
        else:
            raise ValueError(f"unknown wrapper {wrapper!r}")
        _, proto = await asyncio.wait_for(loop.create_connection(lambda: _ClientUpgrade(req), **kw), timeout)
        transport, rest = await asyncio.wait_for(proto.result, timeout)
    except BaseException:
        sock.close()
        raise
    # no await between here and the hand-over, so no byte can slip past
    rest += bytes(proto.extra)
    path = make_path(method)
    path.tls_transport = transport  # the real (TLS) transport under any WebSocket framing
    if wrapper == "http":
        _hand_over(transport, path, rest)
    else:
        _ws_over(transport, path, rest, True, method)
    return path
