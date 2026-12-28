"""Exchange an offer or a short secret over sound (``pip install punchy[acoustic]``).

Uses ggwave (a few bytes per second, robust) to play and listen through the default speaker
and microphone. Offers are long, so they are sent as numbered chunks and reassembled; for a
quicker bootstrap send only a room name and pre-shared key, then use any signaling helper.

    text = await punchy.extras.acoustic.receive_text()   # on one side
    await punchy.extras.acoustic.send_text("pno1....")   # on the other
"""

from __future__ import annotations

import asyncio
from typing import Any

CHUNK = 120
SAMPLE_RATE = 48000


def _gg() -> Any:
    import ggwave

    return ggwave


def encode_chunks(text: str) -> list[str]:
    """Split text into ``i/n:payload`` chunks that each fit one ggwave message."""
    parts = [text[i : i + CHUNK] for i in range(0, len(text), CHUNK)] or [""]
    n = len(parts)
    return [f"{i}/{n}:{p}" for i, p in enumerate(parts)]


def decode_chunks(chunks: list[str]) -> str | None:
    """Reassemble chunks (any order, duplicates fine); None until all are present."""
    got: dict[int, str] = {}
    total = None
    for c in chunks:
        head, _, body = c.partition(":")
        try:
            i, n = (int(x) for x in head.split("/"))
        except ValueError:
            continue
        got[i] = body
        total = n
    if total is None or len(got) < total:
        return None
    return "".join(got[i] for i in range(total))


async def send_text(text: str, *, protocol: int = 1, volume: int = 20) -> None:
    """Play ``text`` (chunked) through the speaker."""
    import numpy as np
    import sounddevice as sd

    gg = _gg()
    loop = asyncio.get_running_loop()
    for chunk in encode_chunks(text):
        wave = gg.encode(chunk, protocolId=protocol, volume=volume)
        samples = np.frombuffer(wave, dtype="float32")

        def play(s: Any = samples) -> None:
            sd.play(s, SAMPLE_RATE)
            sd.wait()

        await loop.run_in_executor(None, play)
        await asyncio.sleep(0.3)


async def receive_text(timeout: float = 120.0) -> str:
    """Listen on the microphone until a full chunked text has arrived."""
    import numpy as np
    import sounddevice as sd

    gg = _gg()
    loop = asyncio.get_running_loop()
    inst = gg.init()
    chunks: list[str] = []
    done: asyncio.Future[str] = loop.create_future()

    def callback(indata: Any, frames: int, time_info: Any, status: Any) -> None:
        res = gg.decode(inst, np.asarray(indata, dtype="float32").tobytes())
        if res:
            chunks.append(res.decode(errors="replace"))
            full = decode_chunks(chunks)
            if full is not None and not done.done():
                loop.call_soon_threadsafe(done.set_result, full)

    with sd.InputStream(channels=1, samplerate=SAMPLE_RATE, dtype="float32", blocksize=1024, callback=callback):
        try:
            return await asyncio.wait_for(done, timeout)
        finally:
            gg.free(inst)
