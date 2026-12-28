"""Local interfaces, address classification and the default gateway."""

from __future__ import annotations

import ipaddress
import socket
import struct
import subprocess
import sys
import time
from dataclasses import dataclass
from typing import Any

AddrTuple = tuple[Any, ...]  # (ip, port) or (ip, port, flowinfo, scope_id)


@dataclass(frozen=True)
class LocalAddress:
    """One address of a local interface."""

    ip: str
    family: int
    prefix: int
    scope_id: int
    interface: str
    kind: str = ""

    @property
    def type(self) -> str:
        """Candidate type (see :func:`addr_type`), computed once."""
        if not self.kind:
            object.__setattr__(self, "kind", addr_type(self.ip))
        return self.kind


def addr_type(ip: str) -> str:
    """Candidate type of an address, following the source probe's naming.

    IPv4: ``host`` (private), ``ll`` (169.254/16), ``overlay`` (100.64/10, CGNAT and
    Tailscale), ``public``, ``loopback``. IPv6: ``ll`` (fe80::/10), ``overlay`` (Tailscale's
    fd7a:115c:a1e0::/48), ``teredo`` (2001::/32), ``host`` (ULA fc00::/7), ``ipv6`` (global),
    ``loopback``.
    """
    try:
        a = ipaddress.ip_address(ip.split("%", 1)[0])
    except ValueError:
        return "unknown"
    if a.is_loopback:
        return "loopback"
    if isinstance(a, ipaddress.IPv4Address):
        if a in _CGNAT:
            return "overlay"
        if a.is_link_local:
            return "ll"
        if a.is_private:
            return "host"
        return "public"
    if a.is_link_local:
        return "ll"
    if a in _TAILSCALE6:
        return "overlay"
    if a in _TEREDO:
        return "teredo"
    if a in _ULA:
        return "host"
    return "ipv6"


_CGNAT = ipaddress.ip_network("100.64.0.0/10")
_TAILSCALE6 = ipaddress.ip_network("fd7a:115c:a1e0::/48")
_TEREDO = ipaddress.ip_network("2001::/32")
_ULA = ipaddress.ip_network("fc00::/7")


_cache: dict[bool, tuple[float, list[LocalAddress]]] = {}
CACHE_SECONDS = 2.0


def local_addresses(include_loopback: bool = False, *, fresh: bool = False) -> list[LocalAddress]:
    """Every unicast address on every interface (IPv4 and IPv6), cached for 2 seconds."""
    hit = _cache.get(include_loopback)
    now = time.monotonic()
    if hit is not None and not fresh and now - hit[0] < CACHE_SECONDS:
        return list(hit[1])
    out = _enumerate(include_loopback)
    _cache[include_loopback] = (now, out)
    return list(out)


def _enumerate(include_loopback: bool) -> list[LocalAddress]:
    import ifaddr  # imported late: it costs about 70 ms

    out: list[LocalAddress] = []
    seen: set[tuple[str, int]] = set()
    try:
        adapters = ifaddr.get_adapters()
    except Exception:  # pragma: no cover - platform failure
        adapters = []
    for ad in adapters:
        for ip in ad.ips:
            if isinstance(ip.ip, tuple):
                addr, _flow, scope = ip.ip
                family = socket.AF_INET6
                addr = addr.split("%", 1)[0]
            else:
                addr, scope, family = ip.ip, 0, socket.AF_INET
            kind = addr_type(addr)
            if kind == "unknown" or (kind == "loopback" and not include_loopback):
                continue
            if family == socket.AF_INET and addr.startswith("0."):
                continue
            key = (addr, scope)
            if key in seen:
                continue
            seen.add(key)
            out.append(LocalAddress(addr, family, ip.network_prefix, scope, ad.nice_name or str(ad.name), kind))
    if include_loopback:
        for addr, fam in (("127.0.0.1", socket.AF_INET), ("::1", socket.AF_INET6)):
            if not any(a.ip == addr for a in out):
                out.append(LocalAddress(addr, fam, 8 if fam == socket.AF_INET else 128, 0, "loopback"))
    return out


_scope_cache: tuple[float, list[int]] = (0.0, [])


def link_local_scopes() -> list[int]:
    """Interface indexes that have an IPv6 link-local address (cached like the addresses)."""
    global _scope_cache
    now = time.monotonic()
    if now - _scope_cache[0] < CACHE_SECONDS and _scope_cache[1]:
        return list(_scope_cache[1])
    scopes: list[int] = []
    for a in local_addresses():
        if a.family == socket.AF_INET6 and a.type == "ll" and a.scope_id and a.scope_id not in scopes:
            scopes.append(a.scope_id)
    _scope_cache = (now, scopes)
    return list(scopes)


def primary_ipv4() -> str | None:
    """The local IPv4 address the default route uses (no packet is sent)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 9))
        ip: str = s.getsockname()[0]
        return None if ip.startswith("0.") else ip
    except OSError:
        return None
    finally:
        s.close()


def broadcast_addresses() -> list[str]:
    """Limited broadcast plus each local IPv4 subnet's directed broadcast."""
    out = ["255.255.255.255"]
    for a in local_addresses():
        if a.family != socket.AF_INET or a.type not in ("host", "public", "overlay") or a.prefix >= 31:
            continue
        try:
            net = ipaddress.ip_network(f"{a.ip}/{a.prefix}", strict=False)
        except ValueError:
            continue
        b = str(net.broadcast_address)
        if b not in out:
            out.append(b)
    return out


def default_gateway() -> str | None:
    """The IPv4 default gateway, or None when it cannot be found."""
    try:
        if sys.platform == "win32":
            gw = _gateway_windows()
        elif sys.platform.startswith("linux"):
            gw = _gateway_linux()
        else:
            gw = _gateway_bsd()
    except Exception:
        gw = None
    return gw


def gateway_guesses() -> list[str]:
    """The detected gateway, then ``.1`` and ``.254`` of the primary subnet."""
    out: list[str] = []
    gw = default_gateway()
    if gw:
        out.append(gw)
    ip = primary_ipv4()
    if ip:
        base = ip.rsplit(".", 1)[0]
        for last in ("1", "254"):
            g = f"{base}.{last}"
            if g != ip and g not in out:
                out.append(g)
    return out


def _gateway_windows() -> str | None:
    import ctypes
    from ctypes import wintypes

    class Row(ctypes.Structure):
        _fields_ = [
            (n, wintypes.DWORD)
            for n in (
                "dest",
                "mask",
                "policy",
                "next_hop",
                "if_index",
                "type",
                "proto",
                "age",
                "next_hop_as",
                "metric1",
                "metric2",
                "metric3",
                "metric4",
                "metric5",
            )
        ]

    row = Row()
    dest = struct.unpack("<I", socket.inet_aton("8.8.8.8"))[0]
    if ctypes.windll.iphlpapi.GetBestRoute(dest, 0, ctypes.byref(row)) != 0:  # type: ignore[attr-defined]
        return None
    hop = socket.inet_ntoa(struct.pack("<I", row.next_hop))
    return None if hop == "0.0.0.0" else hop


def _gateway_linux() -> str | None:
    with open("/proc/net/route") as f:
        for line in f.readlines()[1:]:
            parts = line.split()
            if len(parts) > 3 and parts[1] == "00000000" and int(parts[3], 16) & 2:
                return socket.inet_ntoa(struct.pack("<I", int(parts[2], 16)))
    return None


def _gateway_bsd() -> str | None:
    out = subprocess.run(
        ["route", "-n", "get", "default"], capture_output=True, text=True, timeout=2, check=False
    ).stdout
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("gateway:"):
            gw = line.split(":", 1)[1].strip()
            try:
                ipaddress.IPv4Address(gw)
            except ValueError:
                return None
            return gw
    return None


def addr_key(addr: AddrTuple) -> tuple[str, int, int]:
    """A hashable, normalized form of a socket address: (ip, port, scope)."""
    ip = str(addr[0])
    scope = 0
    if "%" in ip:
        ip, sc = ip.split("%", 1)
        scope = int(sc) if sc.isdigit() else socket.if_nametoindex(sc) if hasattr(socket, "if_nametoindex") else 0
    if len(addr) >= 4:
        scope = int(addr[3]) or scope
    if ip.startswith("::ffff:") and "." in ip:
        ip = ip[7:]
    return (ip, int(addr[1]), scope)


def sockaddr(ip: str, port: int, scope: int = 0) -> AddrTuple:
    """A socket address tuple for ``sendto``/``connect``."""
    if ":" in ip:
        return (ip, port, 0, scope)
    return (ip, port)


def family_of(ip: str) -> int:
    return socket.AF_INET6 if ":" in ip else socket.AF_INET
