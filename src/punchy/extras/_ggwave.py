"""Pure Python + numpy port of the ggwave data-over-sound protocol.

Wire compatible with ggwave 0.4 (https://github.com/ggerganov/ggwave) in its default
configuration: variable-length payloads of 1 to 140 bytes, 48 kHz mono float32 samples,
1024-sample frames, Reed-Solomon ECC and start/end sound markers. Covers the variable-length
protocols, ids 0-8 (audible, ultrasound and dual-tone at normal, fast and fastest speed).
The mono-tone protocols (9-11) only work with fixed-length payloads in ggwave and are not
ported, nor are fixed-length mode, DSS or resampling.

Ported from ggwave by Georgi Gerganov, MIT license:

    Copyright (c) 2020 Georgi Gerganov

and its bundled Reed-Solomon code by Mike Lubinets, MIT license:

    Copyright (c) 2015 Mike Lubinets, github.com/mersinvald

Permission is hereby granted, free of charge, to any person obtaining a copy of this software
and associated documentation files (the "Software"), to deal in the Software without
restriction, including without limitation the rights to use, copy, modify, merge, publish,
distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the
Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or
substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING
BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM,
DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
"""

from __future__ import annotations

import math
from collections import deque
from collections.abc import Iterable
from typing import Any, NamedTuple

import numpy as np

SAMPLE_RATE = 48000
SAMPLES_PER_FRAME = 1024
MAX_LENGTH = 140
DEFAULT_VOLUME = 10

_N = SAMPLES_PER_FRAME
_HZ_PER_BIN = SAMPLE_RATE / _N  # 46.875, exact in float32
_MARKER_BITS = 16
_MARKER_FRAMES = 16
_LENGTH_BYTES = 3  # the length byte plus 2 bytes of ECC
_MARKER_THRESHOLD = 3.0
_HISTORY = 4
_MAX_RECORDED_FRAMES = 2048
_STEPS_PER_FRAME = 16
_ENCODED_SIZE = MAX_LENGTH + 56 + _LENGTH_BYTES  # 140 bytes + their ECC + the length block


class Protocol(NamedTuple):
    name: str
    freq_start: int  # FFT bin of the lowest tone
    frames_per_tx: int
    bytes_per_tx: int


PROTOCOLS: dict[int, Protocol] = {
    0: Protocol("Normal", 40, 9, 3),
    1: Protocol("Fast", 40, 6, 3),
    2: Protocol("Fastest", 40, 3, 3),
    3: Protocol("[U] Normal", 320, 9, 3),
    4: Protocol("[U] Fast", 320, 6, 3),
    5: Protocol("[U] Fastest", 320, 3, 3),
    6: Protocol("[DT] Normal", 24, 9, 1),
    7: Protocol("[DT] Fast", 24, 6, 1),
    8: Protocol("[DT] Fastest", 24, 3, 1),
}
# ggwave's mono-tone protocols; the receiver still listens for their markers
_MONO_TONE_FREQ_START = 24


def ecc_bytes(length: int) -> int:
    return 2 if length < 4 else max(4, 2 * (length // 5))


# --- Reed-Solomon over GF(256), primitive polynomial 0x11d, first root 2^0 ---

_EXP = [0] * 512
_LOG = [0] * 256
_x = 1
for _i in range(255):
    _EXP[_i] = _x
    _LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _EXP[_i] = _EXP[_i - 255]
del _x, _i


def _mul(x: int, y: int) -> int:
    if x == 0 or y == 0:
        return 0
    return _EXP[_LOG[x] + _LOG[y]]


def _div(x: int, y: int) -> int:
    # like the C++ with asserts off: log[0] is 0, so dividing by zero returns x
    if x == 0:
        return 0
    return _EXP[(_LOG[x] + 255 - _LOG[y]) % 255]


def _inv(x: int) -> int:
    return _EXP[255 - _LOG[x]]


def _pow2(power: int) -> int:
    return _EXP[power % 255]


def _poly_mul(p: list[int], q: list[int]) -> list[int]:
    r = [0] * (len(p) + len(q) - 1)
    for j, qj in enumerate(q):
        for i, pi in enumerate(p):
            r[i + j] ^= _mul(pi, qj)
    return r


def _poly_add(p: list[int], q: list[int]) -> list[int]:
    n = max(len(p), len(q))
    r = [0] * n
    for i, v in enumerate(p):
        r[i + n - len(p)] = v
    for i, v in enumerate(q):
        r[i + n - len(q)] ^= v
    return r


def _poly_scale(p: list[int], x: int) -> list[int]:
    return [_mul(v, x) for v in p]


def _poly_eval(p: list[int], x: int) -> int:
    y = p[0]
    for v in p[1:]:
        y = _mul(y, x) ^ v
    return y


_GENERATORS: dict[int, list[int]] = {}


def _generator(ecc: int) -> list[int]:
    gen = _GENERATORS.get(ecc)
    if gen is None:
        gen = [1]
        for i in range(ecc):
            gen = _poly_mul(gen, [1, _pow2(i)])
        _GENERATORS[ecc] = gen
    return gen


def rs_encode(msg: bytes, ecc: int) -> bytes:
    """``msg`` followed by ``ecc`` parity bytes."""
    gen = _generator(ecc)
    out = list(msg) + [0] * ecc
    for i in range(len(msg)):
        coef = out[i]
        if coef:
            for j in range(1, len(gen)):
                out[i + j] ^= _mul(gen[j], coef)
    return bytes(msg) + bytes(out[len(msg) :])


def rs_decode(codeword: bytes, ecc: int) -> bytes | None:
    """Correct up to ``ecc // 2`` byte errors; the message part, or None if uncorrectable."""
    msg = list(codeword)
    n = len(msg)
    synd = [0] + [_poly_eval(msg, _pow2(i)) for i in range(ecc)]
    if not any(synd):
        return bytes(msg[: n - ecc])

    # Berlekamp-Massey on the syndromes (no erasures)
    forney = synd[1:]
    err_loc = [1]
    old_loc = [1]
    for k in range(ecc):
        delta = forney[k]
        for j in range(1, len(err_loc)):
            delta ^= _mul(err_loc[len(err_loc) - j - 1], forney[k - j])
        old_loc.append(0)
        if delta:
            if len(old_loc) > len(err_loc):
                new_loc = _poly_scale(old_loc, delta)
                old_loc = _poly_scale(err_loc, _inv(delta))
                err_loc = new_loc
            err_loc = _poly_add(err_loc, _poly_scale(old_loc, delta))
    shift = 0
    while shift < len(err_loc) and err_loc[shift] == 0:
        shift += 1
    err_loc = err_loc[shift:]
    errs = len(err_loc) - 1
    if errs * 2 > ecc or errs <= 0:
        return None

    # Chien search
    reloc = err_loc[::-1]
    err_pos = [n - 1 - i for i in range(n) if _poly_eval(reloc, _pow2(i)) == 0]
    if len(err_pos) != errs:
        return None

    # Forney: error magnitudes
    c_pos = [n - 1 - p for p in err_pos]
    errata_loc = [1]
    for c in c_pos:
        errata_loc = _poly_mul(errata_loc, [_pow2(c), 1])
    product = _poly_mul(synd[::-1], errata_loc)
    re_eval = product[len(product) - len(errata_loc) :]
    xs = [_pow2(c) for c in c_pos]
    for i, xi in enumerate(xs):
        xi_inv = _inv(xi)
        prime = 1
        for j, xj in enumerate(xs):
            if j != i:
                prime = _mul(prime, 1 ^ _mul(xi_inv, xj))
        y = _mul(xi, _poly_eval(re_eval, xi_inv))
        msg[err_pos[i]] ^= _div(y, prime)
    return bytes(msg[: n - ecc])


# --- encoder ---


def _phase_tables(protocol: Protocol) -> tuple[Any, Any]:
    """The bit-1 and bit-0 sine frames, computed in the same order and precision as ggwave."""
    n_bits = 2 * 16 * 3
    k = np.arange(n_bits, dtype=np.float64)[:, None]
    i = np.arange(_N, dtype=np.float64)[None, :]
    freq = (np.float32(_HZ_PER_BIN * protocol.freq_start) + np.float32(2 * _HZ_PER_BIN) * k.astype(np.float32)).astype(
        np.float64
    )
    phase = (math.pi * k) / (8 * protocol.bytes_per_tx)
    ihz = 1.0 / _HZ_PER_BIN
    t = (2.0 * math.pi) * (i * (1.0 / _N))
    bit1 = np.sin(t * (freq * ihz) + phase).astype(np.float32)
    bit0 = np.sin(t * ((freq + _HZ_PER_BIN) * ihz) + phase).astype(np.float32)
    return bit1, bit0


_TABLES: dict[int, tuple[Any, Any]] = {}
_ENVELOPES: dict[tuple[int, int], Any] = {}


def _tables(protocol_id: int) -> tuple[Any, Any]:
    t = _TABLES.get(protocol_id)
    if t is None:
        t = _TABLES[protocol_id] = _phase_tables(PROTOCOLS[protocol_id])
    return t


def _envelope(cycle: int, n_per_cycle: int) -> Any:
    """Per-sample gain of one frame: a 15% linear fade in and out over the whole tone."""
    key = (cycle, n_per_cycle)
    env = _ENVELOPES.get(key)
    if env is None:
        f32 = np.float32
        n_total = n_per_cycle * _N
        frac = f32(0.15)
        ids = f32(1.0) / (frac * f32(n_total))
        n_begin = int(frac * f32(n_total))
        n_end = int((f32(1.0) - frac) * f32(n_total))
        k = (cycle * _N + np.arange(_N)).astype(np.float32)
        # 1.0 in the middle: ggwave adds the tone unscaled there, and x * 1.0 == x
        env = np.where(k < n_begin, k * ids, np.where(k > n_end, (f32(n_total) - k) * ids, f32(1.0))).astype(np.float32)
        _ENVELOPES[key] = env
    return env


def _add_tone(out: Any, src: Any, volume: Any, env: Any) -> None:
    out += (volume * src) * env


def encode(payload: str | bytes, protocol_id: int = 1, volume: int = DEFAULT_VOLUME) -> Any:
    """The ggwave waveform for ``payload``: 48 kHz mono float32 samples as a numpy array.

    Payloads longer than 140 bytes are truncated, like ggwave does. An empty payload gives an
    empty array. ``volume`` is 0 to 100; ggwave's Python binding defaults to 10.
    """
    data = payload.encode() if isinstance(payload, str) else bytes(payload)
    data = data[:MAX_LENGTH]
    if not 0 <= volume <= 100:
        raise ValueError(f"volume must be 0 to 100, not {volume}")
    if not data:
        return np.zeros(0, dtype=np.float32)
    if protocol_id not in PROTOCOLS:
        raise ValueError(f"unsupported protocol id {protocol_id}; variable-length protocols are 0 to 8")
    proto = PROTOCOLS[protocol_id]
    bpt, fpt = proto.bytes_per_tx, proto.frames_per_tx

    n = len(data)
    encoded = rs_encode(bytes([n]), 2) + rs_encode(data, ecc_bytes(n))
    n_tx = -(-len(encoded) // bpt)
    encoded += bytes(n_tx * bpt - len(encoded))
    data_frames = n_tx * fpt
    total_frames = 2 * _MARKER_FRAMES + data_frames

    bit1, bit0 = _tables(protocol_id)
    vol = np.float32(volume / 100.0)
    out = np.zeros((total_frames, _N), dtype=np.float32)

    marker_tones = [(bit1 if i % 2 == 0 else bit0)[i] for i in range(_MARKER_BITS)]
    end_tones = [(bit0 if i % 2 == 0 else bit1)[i] for i in range(_MARKER_BITS)]
    marker_scale = np.float32(1.0) / np.float32(_MARKER_BITS)
    for f in range(_MARKER_FRAMES):
        env = _envelope(f, _MARKER_FRAMES)
        for tones, row in ((marker_tones, out[f]), (end_tones, out[_MARKER_FRAMES + data_frames + f])):
            for tone in tones:
                _add_tone(row, tone, vol, env)
            row *= marker_scale

    data_scale = np.float32(1.0) / np.float32(2 * bpt)
    for tx in range(n_tx):
        chunk = encoded[tx * bpt : (tx + 1) * bpt]
        # tone k sits at bin freq_start + k; two nibbles per byte, 16 tones per nibble
        ks = sorted(k for j, b in enumerate(chunk) for k in ((2 * j) * 16 + (b & 15), (2 * j + 1) * 16 + (b >> 4)))
        tones = [(bit0 if k % 2 else bit1)[k // 2] for k in ks]
        for cyc in range(fpt):
            row = out[_MARKER_FRAMES + tx * fpt + cyc]
            env = _envelope(cyc, fpt)
            for tone in tones:
                _add_tone(row, tone, vol, env)
            row *= data_scale
    return out.reshape(-1)


# --- decoder ---


class Decoder:
    """Streaming ggwave receiver. Feed float32 blocks of any size; get a payload when one ends.

    Mirrors ggwave's variable-length receiver: it listens for the start marker of every
    protocol at once, records until the end marker, then searches for the frame alignment and
    protocol whose Reed-Solomon blocks decode.
    """

    def __init__(self, protocols: Iterable[int] | None = None) -> None:
        ids = sorted(PROTOCOLS if protocols is None else set(protocols))
        for pid in ids:
            if pid not in PROTOCOLS:
                raise ValueError(f"unsupported protocol id {pid}")
        self._protocols = [(pid, PROTOCOLS[pid]) for pid in ids]
        # ggwave also checks the markers of its mono-tone protocols, which start where [DT] does
        starts = [p.freq_start for _, p in self._protocols]
        if protocols is None:
            starts.append(_MONO_TONE_FREQ_START)
        self._marker_starts = list(dict.fromkeys(starts))
        self._marker_bins = [np.arange(_MARKER_BITS) * 2 + fs for fs in self._marker_starts]
        self._even = np.arange(_MARKER_BITS) % 2 == 0
        max_frames = max((p.frames_per_tx for _, p in self._protocols), default=0)
        self._max_record = 2 * _MARKER_FRAMES + max_frames * ((MAX_LENGTH + ecc_bytes(MAX_LENGTH)) // 1 + 1)

        self._pending = np.zeros(0, dtype=np.float32)
        self._history = np.zeros((_HISTORY, _N), dtype=np.float32)
        self._history_id = 0
        self._spectrum = np.zeros(_N // 2 + 1)
        self._recorded = np.zeros((_MAX_RECORDED_FRAMES + 2 * _MARKER_FRAMES) * _N, dtype=np.float32)
        self._encoded = bytearray(_ENCODED_SIZE)
        self._receiving = False
        self._marker_start = 0
        self._recv_frames = 0
        self._to_record = 0
        self._left_to_record = 0
        self._results: deque[bytes] = deque()

    @property
    def receiving(self) -> bool:
        """True between a start marker and the end of its message."""
        return self._receiving

    def decode(self, samples: Any) -> bytes | None:
        """Consume ``samples`` (float32, mono, 48 kHz); return a payload if one completed."""
        block = np.asarray(samples, dtype=np.float32).reshape(-1)
        buf = np.concatenate((self._pending, block)) if self._pending.size else block
        n_frames = buf.size // _N
        for f in range(n_frames):
            self._frame(buf[f * _N : (f + 1) * _N])
        self._pending = buf[n_frames * _N :].copy()
        return self._results.popleft() if self._results else None

    def _frame(self, frame: Any) -> None:
        self._history[self._history_id] = frame
        self._history_id = (self._history_id + 1) % _HISTORY
        if self._history_id == 0 or self._receiving:
            avg = self._history.sum(axis=0, dtype=np.float32) * np.float32(1.0 / _HISTORY)
            self._spectrum = np.abs(np.fft.rfft(avg)) ** 2

        analyzing = False
        if self._left_to_record > 0:
            at = (self._to_record - self._left_to_record) * _N
            self._recorded[at : at + _N] = frame
            self._left_to_record -= 1
            if self._left_to_record <= 0:
                analyzing = True

        if analyzing:
            result = self._analyze()
            if result is not None:
                self._results.append(result)
            self._to_record = 0
            self._receiving = False
            self._spectrum = np.zeros_like(self._spectrum)

        s = self._spectrum
        if not self._receiving:
            for fs, bins in zip(self._marker_starts, self._marker_bins):
                a, b = s[bins], _MARKER_THRESHOLD * s[bins + 1]
                if np.all(np.where(self._even, a > b, a < b)):
                    self._marker_start = fs
                    self._receiving = True
                    self._recv_frames = self._max_record
                    self._to_record = self._left_to_record = self._max_record
                    break
        else:
            for bins in self._marker_bins:
                a, b = s[bins], _MARKER_THRESHOLD * s[bins + 1]
                if np.all(np.where(self._even, a < b, a > b)):
                    if self._to_record > 1:
                        self._recv_frames -= self._left_to_record - 1
                        self._left_to_record = 1
                    break

    def _nibbles(self, starts: Any, proto: Protocol) -> Any:
        """Strongest tone of each nibble group, for windows of ``frames_per_tx`` summed frames.

        ``starts`` are window offsets in steps of 1/16 frame, as ggwave searches them.
        """
        # every frame that starts on a step boundary, as a view without copying
        step = _N // _STEPS_PER_FRAME
        rec = self._recorded
        frames = np.lib.stride_tricks.as_strided(
            rec, shape=((rec.size - _N) // step + 1, _N), strides=(step * rec.itemsize, rec.itemsize), writeable=False
        )
        windows = frames[starts]
        for c in range(1, proto.frames_per_tx):
            windows += frames[starts + c * _STEPS_PER_FRAME]
        power = np.abs(np.fft.rfft(windows, axis=1)) ** 2
        groups = 2 * proto.bytes_per_tx
        bins = proto.freq_start + np.arange(groups * 16)
        return power[:, bins].reshape(len(starts), groups, 16).argmax(axis=2)

    def _analyze(self) -> bytes | None:
        recv = self._recv_frames
        enc = self._encoded
        for _pid, proto in self._protocols:
            if proto.freq_start != self._marker_start:
                continue
            bpt, fpt = proto.bytes_per_tx, proto.frames_per_tx
            step_tx = fpt * _STEPS_PER_FRAME
            max_tx = min(1024, (_ENCODED_SIZE - 1) // bpt)
            end = recv * _STEPS_PER_FRAME

            # ggwave checks the length after window itx once itx * bpt > 3, so it reads that many first
            first = _LENGTH_BYTES // bpt + 2
            offsets = np.arange(_MARKER_FRAMES * _STEPS_PER_FRAME - 1, -1, -1)
            heads = self._nibbles((offsets[:, None] + np.arange(first) * step_tx).reshape(-1), proto)
            heads = heads.reshape(len(offsets), first, 2 * bpt)
            for row, ii in enumerate(offsets.tolist()):
                # windows ggwave reads at this offset before a bound stops it
                avail = min(max_tx, max(0, -(-(end - ii) // step_tx)))
                n_head = min(first, avail)
                for itx in range(n_head):
                    nib = heads[row, itx]
                    for j in range(bpt):
                        enc[itx * bpt + j] = int(nib[2 * j]) | (int(nib[2 * j + 1]) << 4)
                if n_head < first:
                    continue
                head = rs_decode(bytes(enc[:_LENGTH_BYTES]), 2)
                if head is None or not 0 < head[0] <= MAX_LENGTH:
                    continue
                length = head[0]
                ecc = ecc_bytes(length)
                n_total = _LENGTH_BYTES + length + ecc
                frames = 2 * _MARKER_FRAMES + -(-n_total // bpt) * fpt
                if recv > frames or recv < frames - 2 * _MARKER_FRAMES:
                    continue
                last = min((n_total + 1) // bpt + 1, avail - 1)
                if last >= first:
                    tx = np.arange(first, last + 1)
                    nibs = self._nibbles(ii + tx * step_tx, proto)
                    for itx, nib in zip(tx.tolist(), nibs):
                        for j in range(bpt):
                            enc[itx * bpt + j] = int(nib[2 * j]) | (int(nib[2 * j + 1]) << 4)
                data = rs_decode(bytes(enc[_LENGTH_BYTES:n_total]), ecc)
                if data is not None:
                    return data
        return None
