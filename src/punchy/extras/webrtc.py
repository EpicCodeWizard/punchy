"""WebRTC data channels as candidate paths (``pip install punchy[webrtc]``, uses aiortc).

Enabled with ``Config(webrtc=True)`` on both sides. Each offer carries its own SDP offer
(with ICE candidates; STUN only, never TURN). Offers are made at the same time, so roles are
settled by the peer ids: the side with the lower id is the WebRTC offerer and the other side
answers its SDP. The answer goes over the first punchy path that works (or the signaling
channel), so WebRTC usually joins after the race and still takes part in the speed test.

Two methods: ``webrtc`` (an ordered, reliable channel that carries punchy's reliable frames)
and ``webrtcu`` (an unordered channel with no retransmissions, for datagrams). Each side
proves it holds the link keys with an HMAC before any data flows.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import struct
from typing import TYPE_CHECKING, Any

from aiortc import RTCConfiguration, RTCIceServer, RTCPeerConnection, RTCSessionDescription

from ..paths import FrameReader, Path, clock
from ..stun import parse_server

if TYPE_CHECKING:
    from ..engine import Agent

CHUNK = 16 * 1024


class WebRtcPath(Path):
    """A path over a pair of WebRTC data channels."""

    kind = "webrtc"

    def __init__(self, mgr: WebRtcManager, reliable: Any, unreliable: Any) -> None:
        assert mgr.agent.link is not None
        super().__init__(mgr.agent.link, "webrtc")
        self.mgr = mgr
        self.ch = reliable
        self.dg = unreliable
        self._reader = FrameReader(lambda f: self.link._on_frame(self, f))
        self._authed = False
        self.ready: asyncio.Future[WebRtcPath | None] = self._loop.create_future()
        self.dg_echo: asyncio.Future[float] | None = None
        reliable.on("message", self._on_message)
        reliable.on("close", lambda: self._gone("data channel closed"))
        if unreliable is not None:
            unreliable.on("message", self._on_dgram)

    def _token(self, pub: bytes) -> bytes:
        keys = self.mgr.agent.keys
        assert keys is not None
        return hmac.new(keys.master, b"webrtc " + pub, hashlib.sha256).digest()

    def start(self) -> None:
        keys = self.mgr.agent.keys
        assert keys is not None
        self.ch.send(self._token(keys.my_public))

    def _on_message(self, msg: Any) -> None:
        if isinstance(msg, str):
            msg = msg.encode()
        self.last_rx = self._loop.time()
        self.bytes_received += len(msg)
        if not self._authed:
            keys = self.mgr.agent.keys
            assert keys is not None
            if not hmac.compare_digest(bytes(msg[:32]), self._token(keys.peer_public)):
                self._gone("bad auth token")
                return
            self._authed = True
            self.validated = True
            if not self.ready.done():
                self.ready.set_result(self)
            msg = msg[32:]
            if not msg:
                return
        self._reader.feed(msg)

    def _on_dgram(self, msg: Any) -> None:
        if not self._authed or not isinstance(msg, (bytes, bytearray)):
            return
        self.last_rx = self._loop.time()
        head = msg[:1]
        if head == b"P":
            self.dg.send(b"Q" + bytes(msg[1:]))
            self.mgr.agent.ok("webrtcu", None, "answered an unreliable-channel probe")
        elif head == b"Q" and len(msg) >= 9:
            r = clock() - struct.unpack("!d", bytes(msg[1:9]))[0]
            self._rtt_sample(r)
            if self.dg_echo is not None and not self.dg_echo.done():
                self.dg_echo.set_result(r)
        elif head == b"D":
            self.link._on_datagram(self, bytes(msg[1:]))

    def _gone(self, reason: str) -> None:
        if not self.ready.done():
            self.ready.set_result(None)
        if self.validated:
            self._die()
        self.dead = True

    def send_frame(self, frame: bytes) -> None:
        if self.dead:
            return
        data = len(frame).to_bytes(4, "big") + frame
        for i in range(0, len(data), CHUNK):
            self.ch.send(data[i : i + CHUNK])
        self.bytes_sent += len(data)

    def send_datagram(self, data: bytes) -> None:
        if not self.dead and self.dg is not None:
            self.dg.send(b"D" + data)

    @property
    def max_datagram(self) -> int:
        return 1100

    def writable(self) -> bool:
        return int(getattr(self.ch, "bufferedAmount", 0) or 0) < (4 << 20)

    def ping(self) -> None:
        if not self.dead and self.dg is not None and self._authed:
            self.dg.send(b"P" + struct.pack("!d", clock()))

    def close(self, reason: str = "") -> None:
        if not self.dead:
            self._gone(reason)
            self._loop.create_task(self.mgr.close())

    def local_text(self) -> str:
        return "webrtc"

    def remote_text(self) -> str:
        return "data channel"


class WebRtcManager:
    """One RTCPeerConnection per connect, created while the offer is built."""

    method = "webrtc"

    def __init__(self, agent: Agent) -> None:
        self.agent = agent
        self.pc: Any = None
        self.channels: dict[str, Any] = {}
        self.path: WebRtcPath | None = None
        self.sdp = ""
        self.offerer: bool | None = None
        agent.signal_handlers["rtc"] = self.on_signal

    def _new_pc(self) -> Any:
        servers = []
        for s in self.agent.cfg.stun_list():
            host, port = parse_server(s)
            servers.append(RTCIceServer(urls=f"stun:{host}:{port}"))
        pc = RTCPeerConnection(RTCConfiguration(iceServers=servers))

        @pc.on("datachannel")
        def _on_channel(ch: Any) -> None:
            self.channels[ch.label] = ch
            ch.on("open", self._maybe_ready)
            if ch.label == "punchy-dg" and self.path is not None and self.path.dg is None:
                self.path.dg = ch
                ch.on("message", self.path._on_dgram)
            self._maybe_ready()

        return pc

    async def prepare(self) -> None:
        """Create the SDP offer (ICE gathering included) that goes into this side's offer."""
        self.pc = self._new_pc()
        rel = self.pc.createDataChannel("punchy", ordered=True)
        dg = self.pc.createDataChannel("punchy-dg", ordered=False, maxRetransmits=0)
        self.channels = {"punchy": rel, "punchy-dg": dg}
        rel.on("open", self._maybe_ready)
        await asyncio.wait_for(self.pc.setLocalDescription(await self.pc.createOffer()), 10.0)
        self.sdp = self.pc.localDescription.sdp

    def offer_fields(self) -> dict[str, Any]:
        return {"webrtc": self.sdp} if self.sdp else {}

    def on_hello(self, msg: dict[str, Any]) -> None:
        peer_sdp = msg.get("webrtc")
        keys = self.agent.keys
        if not isinstance(peer_sdp, str) or keys is None:
            for m in ("webrtc", "webrtcu"):
                self.agent.skip(m, "the peer has WebRTC off")
            return
        # the lower peer id makes the WebRTC offer; controlling is the higher id
        self.offerer = not keys.controlling
        if not self.offerer:
            self.agent.spawn(self._answer(peer_sdp))

    def on_launch(self, methods: list[str]) -> None:
        if self.offerer is not None and ("webrtc" in methods or "webrtcu" in methods):
            self.agent.attempted("webrtc")
            self.agent.spawn(self._await())

    async def _answer(self, sdp: str) -> None:
        old = self.pc
        self.pc = self._new_pc()
        self.channels = {}
        if old is not None:
            self.agent.spawn(old.close())
        await self.pc.setRemoteDescription(RTCSessionDescription(sdp=sdp, type="offer"))
        await self.pc.setLocalDescription(await self.pc.createAnswer())
        await self.agent.signal({"t": "rtc", "type": "answer", "sdp": self.pc.localDescription.sdp})

    def on_signal(self, msg: dict[str, Any]) -> None:
        if msg.get("type") == "answer" and isinstance(msg.get("sdp"), str) and self.offerer:
            self.agent.spawn(self.pc.setRemoteDescription(RTCSessionDescription(sdp=msg["sdp"], type="answer")))

    def _maybe_ready(self) -> None:
        rel = self.channels.get("punchy")
        if self.path is not None or rel is None or getattr(rel, "readyState", "") != "open":
            return
        self.path = WebRtcPath(self, rel, self.channels.get("punchy-dg"))
        self.path.start()

    async def _await(self) -> None:
        loop = asyncio.get_running_loop()
        end = loop.time() + self.agent.cfg.timeout + self.agent.cfg.upgrade_time
        while self.path is None and loop.time() < end:
            await asyncio.sleep(0.05)
            self._maybe_ready()
        if self.path is None:
            self.agent.fail("webrtc", "the data channel never opened (ICE failed)")
            self.agent.fail("webrtcu", "the data channel never opened (ICE failed)")
            return
        try:
            r = await asyncio.wait_for(self.path.ready, 10.0)
        except asyncio.TimeoutError:
            r = None
        if r is None:
            self.agent.fail("webrtc", "the data channel opened but did not authenticate")
            return
        self.agent.ok("webrtc", None, "aiortc data channel (reliable, ordered)")
        self.agent._add_path(self.path)
        if self.path.dg is not None and self.agent.cfg.allows("webrtcu"):
            self.path.dg_echo = loop.create_future()
            for _ in range(10):
                self.path.ping()
                try:
                    rtt = await asyncio.wait_for(asyncio.shield(self.path.dg_echo), 0.5)
                    self.agent.ok("webrtcu", rtt, "unordered channel, no retransmissions")
                    return
                except asyncio.TimeoutError:
                    continue
            self.agent.fail("webrtcu", "no answer on the unreliable channel")

    async def close(self) -> None:
        try:
            if self.pc is not None:
                await self.pc.close()
        except Exception:
            pass
