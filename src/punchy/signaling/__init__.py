"""Signaling channels: how two peers swap the messages a connect needs.

Built in: :class:`MemorySignaling` (tests), :class:`RendezvousSignaling` (a ``punchy server``),
:class:`ManualSignaling` (copy-paste tokens), :class:`LanSignaling` (multicast/broadcast),
:class:`SweepSignaling` (/24 TCP sweep) and :class:`CallbackSignaling` (wrap any text channel).
For bootstrap, :mod:`punchy.extras` adds QR codes and sound.
"""

from .base import Message, Signaling
from .callback import CallbackSignaling, QueueSignaling
from .lan import LanSignaling, PeerSocketSignaling, SweepSignaling
from .manual import ManualSignaling, decode_token, encode_token
from .memory import MemorySignaling
from .rendezvous import RendezvousSignaling, room_id

__all__ = [
    "CallbackSignaling",
    "LanSignaling",
    "ManualSignaling",
    "MemorySignaling",
    "Message",
    "PeerSocketSignaling",
    "QueueSignaling",
    "RendezvousSignaling",
    "Signaling",
    "SweepSignaling",
    "decode_token",
    "encode_token",
    "room_id",
]
