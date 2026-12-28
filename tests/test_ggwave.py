"""The pure Python ggwave port: Reed-Solomon, encoder, decoder and the acoustic helpers.

``data/ggwave_reference.npz`` was made with the real ggwave 0.4.3 (C++, through its Python
binding): 400 exact samples at random positions of ten waveforms covering protocols 0-8, and
one whole waveform as int16.
"""

from __future__ import annotations

import asyncio
import random
import sys
import threading
import types
from pathlib import Path
from typing import Any

import pytest

np = pytest.importorskip("numpy")

from punchy.extras import _ggwave, acoustic  # noqa: E402

REFERENCE = Path(__file__).parent / "data" / "ggwave_reference.npz"
CHUNK = ("0/3:" + "pno1" + "AbCdEfGh" * 14 + "xyz!")[:124].encode()


def run(wave: Any, block: int = 1024, lead: int = 0, decoder: Any = None) -> list[bytes]:
    """Feed ``wave`` (after ``lead`` samples of silence, plus a silent tail) in blocks."""
    d = decoder or _ggwave.Decoder()
    x = np.concatenate([np.zeros(lead, np.float32), wave, np.zeros(60000, np.float32)]).astype(np.float32)
    out = []
    for i in range(0, len(x), block):
        r = d.decode(x[i : i + block])
        while r is not None:
            out.append(r)
            r = d.decode(())
    return out


def test_reed_solomon_round_trip_and_correction() -> None:
    rng = random.Random(1)
    for length in (1, 3, 4, 11, 60, 140):
        ecc = _ggwave.ecc_bytes(length)
        msg = bytes(rng.randrange(256) for _ in range(length))
        code = _ggwave.rs_encode(msg, ecc)
        assert code[:length] == msg and len(code) == length + ecc
        assert _ggwave.rs_decode(code, ecc) == msg
        bad = bytearray(code)
        for pos in rng.sample(range(len(code)), ecc // 2):
            bad[pos] ^= rng.randrange(1, 256)
        assert _ggwave.rs_decode(bytes(bad), ecc) == msg


def test_reed_solomon_known_vector() -> None:
    # the length block ggwave sends for a 1-byte payload
    assert _ggwave.rs_encode(b"\x01", 2) == b"\x01\x03\x02"


def test_ecc_sizes() -> None:
    assert [_ggwave.ecc_bytes(n) for n in (1, 3, 4, 10, 25, 140)] == [2, 2, 4, 4, 10, 56]


def test_encoder_matches_real_ggwave() -> None:
    ref = np.load(REFERENCE)
    keys = sorted(k[: -len("_meta")] for k in ref.files if k.endswith("_meta"))
    assert len(keys) == 10
    for key in keys:
        pid, volume, n = (int(v) for v in ref[f"{key}_meta"])
        wave = _ggwave.encode(ref[f"{key}_payload"].tobytes(), pid, volume)
        assert wave.dtype == np.float32 and len(wave) == n, key
        # the C++ output is reproduced bit for bit; allow for 1-ulp differences between libms
        np.testing.assert_allclose(wave[ref[f"{key}_idx"]], ref[f"{key}_val"], rtol=0, atol=1e-6, err_msg=key)


def test_decoder_reads_real_ggwave_audio() -> None:
    ref = np.load(REFERENCE)
    real = ref["full_int16"].astype(np.float32) / 32767
    payload = ref["full_payload"].tobytes()
    assert run(real) == [payload]
    assert run(real * 0.2, block=333, lead=12345) == [payload]


@pytest.mark.parametrize("pid", range(9))
def test_round_trip_every_protocol(pid: int) -> None:
    for msg in (b"a", b"hello world"):
        assert run(_ggwave.encode(msg, pid, 20), lead=517) == [msg]


@pytest.mark.parametrize("pid", [0, 1, 2, 3, 4, 5, 8])
def test_round_trip_full_chunk(pid: int) -> None:
    # [DT] Normal and Fast fail on long payloads in ggwave itself: their data tones can look
    # like an end marker
    assert run(_ggwave.encode(CHUNK, pid, 20)) == [CHUNK]


@pytest.mark.parametrize(
    ("noise", "gain", "lead", "block"),
    [(0.01, 1.0, 517, 333), (0.02, 0.5, 12345, 4096), (0.03, 2.0, 77, 1000), (0.0, 0.05, 3, 1)],
)
def test_round_trip_noise_gain_offset_blocks(noise: float, gain: float, lead: int, block: int) -> None:
    rng = np.random.default_rng(7)
    msg = "héllo ✓ 0/1:pno1".encode()
    wave = _ggwave.encode(msg, 1, 20) * gain
    wave = (wave + rng.normal(0, noise, wave.size)).astype(np.float32)
    if block == 1:
        # one sample at a time is slow in Python, so only check the buffering on a short stretch
        d = _ggwave.Decoder()
        for s in wave[:5000]:
            assert d.decode(np.array([s], np.float32)) is None
        assert run(wave[5000:], block=1024, decoder=d) == [msg]
    else:
        assert run(wave, block=block, lead=lead) == [msg]


def test_back_to_back_messages_and_any_protocol() -> None:
    gap = np.zeros(20000, np.float32)
    x = np.concatenate([_ggwave.encode(b"first", 1, 20), gap, _ggwave.encode(b"second", 4, 20)])
    assert run(x, block=4096) == [b"first", b"second"]


def test_silence_and_noise_decode_nothing() -> None:
    rng = np.random.default_rng(3)
    assert run(np.zeros(100000, np.float32)) == []
    assert run(rng.normal(0, 0.1, 200000).astype(np.float32)) == []


def test_restricted_protocols() -> None:
    # not b"hi": its 2 ECC bytes let a misaligned window pass, and ggwave with the same
    # protocols enabled returns the same wrong b"\xbf\x00"
    wave = _ggwave.encode(b"hello", 1, 20)
    assert run(wave, decoder=_ggwave.Decoder([0, 1, 2])) == [b"hello"]
    assert run(wave, decoder=_ggwave.Decoder([3, 4, 5])) == []
    with pytest.raises(ValueError):
        _ggwave.Decoder([9])


def test_encode_edge_cases() -> None:
    assert _ggwave.encode(b"", 1, 20).size == 0
    assert len(_ggwave.encode(b"x" * 200, 2, 20)) == len(_ggwave.encode(b"x" * 140, 2, 20))
    assert run(_ggwave.encode(b"x" * 200, 2, 20)) == [b"x" * 140]
    peak = float(np.max(np.abs(_ggwave.encode(b"loud", 1, 100))))
    assert 0.5 < peak <= 1.0
    assert float(np.max(np.abs(_ggwave.encode(b"loud", 1, 0)))) == 0.0
    for bad_volume in (-1, 101):
        with pytest.raises(ValueError):
            _ggwave.encode(b"a", 1, bad_volume)
    for bad_pid in (-1, 9, 12):
        with pytest.raises(ValueError):
            _ggwave.encode(b"a", bad_pid, 20)


def test_decoder_is_fast() -> None:
    import time

    wave = _ggwave.encode(CHUNK, 1, 20)
    d = _ggwave.Decoder()
    start = time.perf_counter()
    run(wave[: 200 * 1024], decoder=d)
    per_block = (time.perf_counter() - start) / (len(wave[: 200 * 1024]) / 1024 + 60)
    assert per_block < 1024 / _ggwave.SAMPLE_RATE / 10  # 10x faster than real time, with headroom


def test_chunks() -> None:
    text = "pno1" + "z" * 300
    chunks = acoustic.encode_chunks(text)
    assert len(chunks) == 3 and all(len(c.encode()) <= _ggwave.MAX_LENGTH for c in chunks)
    assert acoustic.decode_chunks(chunks[::-1] + chunks[:1]) == text
    assert acoustic.decode_chunks(chunks[:2]) is None
    assert acoustic.decode_chunks(acoustic.encode_chunks("")) == ""


class _FakeSoundDevice(types.ModuleType):
    """Plays into a list; the input stream replays that list to the callback in real-size blocks."""

    def __init__(self) -> None:
        super().__init__("sounddevice")
        self.played: list[Any] = []

    def play(self, samples: Any, rate: int) -> None:
        assert rate == acoustic.SAMPLE_RATE and samples.dtype == np.float32
        self.played.append(samples)

    def wait(self) -> None:
        pass

    def InputStream(self, **kw: Any) -> Any:
        return _FakeStream(self, kw["blocksize"], kw["callback"])


class _FakeStream:
    def __init__(self, sd: _FakeSoundDevice, blocksize: int, callback: Any) -> None:
        gap = np.zeros(14400, np.float32)
        self.audio = np.concatenate([x for s in sd.played for x in (gap, s)] + [np.zeros(60000, np.float32)])
        self.blocksize, self.callback = blocksize, callback
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.feed, daemon=True)

    def feed(self) -> None:
        for i in range(0, len(self.audio) - self.blocksize, self.blocksize):
            if self.stop.is_set():
                return
            self.callback(self.audio[i : i + self.blocksize].reshape(-1, 1), self.blocksize, None, None)

    def __enter__(self) -> _FakeStream:
        self.thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.stop.set()
        self.thread.join()


async def test_send_and_receive_text(monkeypatch: pytest.MonkeyPatch) -> None:
    sd = _FakeSoundDevice()
    monkeypatch.setitem(sys.modules, "sounddevice", sd)
    text = "pno1." + "".join(chr(65 + (i * 7) % 26) for i in range(250))
    await acoustic.send_text(text, protocol=2)
    assert len(sd.played) == 3
    assert await asyncio.wait_for(acoustic.receive_text(timeout=60), 90) == text
