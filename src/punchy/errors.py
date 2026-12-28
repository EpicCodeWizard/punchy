"""Exceptions raised by punchy."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .methods import MethodResult


class PunchyError(Exception):
    """Base class for every punchy error."""


class ConnectError(PunchyError):
    """No path to the peer could be established.

    ``report`` lists what each method did, so the caller can show why.
    """

    def __init__(self, message: str, report: list[MethodResult] | None = None) -> None:
        super().__init__(message)
        self.report: list[MethodResult] = list(report or [])


class AuthError(ConnectError):
    """The peer failed authentication (wrong pre-shared key or identity)."""


class SignalingError(PunchyError):
    """The signaling channel failed or delivered something unusable."""


class LinkClosed(PunchyError, ConnectionError):
    """The link is closed: by either side, or because every path died."""


class StreamReset(PunchyError, ConnectionError):
    """The stream was reset by the peer or locally."""
