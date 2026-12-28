"""QR codes for offers and signaling tokens (``pip install punchy[qr]``, uses segno).

An offer string is long for a QR code (about 1 to 2 KB, so a dense code); it still scans
from a screen at a normal phone distance. Reading a code back needs a camera library; any
scanner that returns the text works with :meth:`punchy.Offer.from_string`.
"""

from __future__ import annotations

import io


def render(text: str, path: str | None = None, *, scale: int = 4) -> str:
    """Write ``text`` as a QR code to ``path`` (PNG or SVG by extension) and return the path,
    or return the code drawn with terminal characters when ``path`` is None."""
    import segno

    qr = segno.make(text, error="l", micro=False)
    if path is not None:
        qr.save(path, scale=scale)
        return path
    buf = io.StringIO()
    qr.terminal(out=buf, compact=True)
    return buf.getvalue()


def show(text: str) -> None:
    """Print ``text`` as a QR code on the terminal."""
    print(render(text))
