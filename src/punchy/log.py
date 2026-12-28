"""Debug output through the standard :mod:`logging` module.

Every punchy logger sits under ``"punchy"`` (``punchy.engine``, ``punchy.session``,
``punchy.link``). By default the library only adds a :class:`logging.NullHandler`, so it prints
nothing and an application's own logging configuration decides what is shown. ``debug=True``
on a :class:`punchy.Link` turns the ``"punchy"`` logger up to DEBUG and, when neither it nor
the root logger has a handler, prints to stderr.
"""

from __future__ import annotations

import logging
from collections.abc import MutableMapping
from typing import TYPE_CHECKING, Any

ROOT = "punchy"
FORMAT = "%(asctime)s.%(msecs)03d %(name)s %(levelname)s %(message)s"
DATEFMT = "%H:%M:%S"

Debug = bool | int | logging.Logger | None
"""What ``Config.debug`` accepts: False (off), True (DEBUG), a level, or a logger to write to."""

logging.getLogger(ROOT).addHandler(logging.NullHandler())

if TYPE_CHECKING:
    _Adapter = logging.LoggerAdapter[logging.Logger]
else:
    _Adapter = logging.LoggerAdapter


class _Forward(logging.Handler):
    """Hands punchy's records to another logger (``debug=<Logger>``)."""

    def __init__(self, target: logging.Logger) -> None:
        super().__init__()
        self.target = target

    def emit(self, record: logging.LogRecord) -> None:
        if self.target.isEnabledFor(record.levelno):
            self.target.handle(record)


def setup(debug: Debug) -> None:
    """Apply a ``debug`` setting. Off (False, None, 0) changes nothing."""
    if debug is None or debug is False:
        return
    root = logging.getLogger(ROOT)
    if isinstance(debug, logging.Logger):
        root.setLevel(logging.DEBUG)
        if not any(isinstance(h, _Forward) and h.target is debug for h in root.handlers):
            root.addHandler(_Forward(debug))
        # the target logger propagates on its own; going up from "punchy" too would print twice
        root.propagate = False
        return
    level = logging.DEBUG if debug is True else int(debug)
    if level <= 0:
        return
    root.setLevel(level)
    has_handler = any(not isinstance(h, logging.NullHandler) for h in root.handlers)
    if not has_handler and not logging.getLogger().handlers:
        h = logging.StreamHandler()
        h.setFormatter(logging.Formatter(FORMAT, DATEFMT))
        root.addHandler(h)


class Tagged(_Adapter):
    """A logger that prefixes each message with a short id, so two links in one process (as
    in the tests) can be told apart."""

    def process(self, msg: Any, kwargs: MutableMapping[str, Any]) -> tuple[Any, MutableMapping[str, Any]]:
        return f"[{(self.extra or {}).get('tag', '')}] {msg}", kwargs


def get(name: str, tag: str = "") -> Tagged:
    """The logger ``punchy.<name>`` with ``tag`` in front of every message."""
    return Tagged(logging.getLogger(f"{ROOT}.{name}"), {"tag": tag})
