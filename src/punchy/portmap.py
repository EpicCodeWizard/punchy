"""Router port mapping: NAT-PMP (RFC 6886), PCP (RFC 6887, IPv4 maps and IPv6 pinholes) and
UPnP-IGD (SSDP discovery plus SOAP). Every mapping can be released again."""

from __future__ import annotations

import asyncio
import ipaddress
import os
import re
import socket
import struct
import sys
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin, urlparse

SSDP_ADDR = ("239.255.255.250", 1900)
_IGD_TARGETS = (
    "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
    "urn:schemas-upnp-org:device:InternetGatewayDevice:2",
    "urn:schemas-upnp-org:service:WANIPConnection:1",
    "urn:schemas-upnp-org:service:WANIPConnection:2",
    "urn:schemas-upnp-org:service:WANPPPConnection:1",
)


@dataclass
class Mapping:
    """A port the router forwards to us. ``method`` is ``natpmp``, ``pcp`` or ``upnp``."""

    method: str
    protocol: str
    internal_port: int
    external_ip: str
    external_port: int
    lifetime: int
    gateway: str = ""
    extra: dict[str, Any] = field(default_factory=dict)

    async def release(self, pmp_port: int = 5351) -> None:
        """Delete the mapping on the router (best effort)."""
        try:
            if self.method == "natpmp":
                await _udp_request(
                    self.gateway, pmp_port, natpmp_map_request(self.protocol, self.internal_port, 0, 0), (0.25,)
                )
            elif self.method == "pcp":
                req = pcp_map_request(
                    self.protocol, self.internal_port, self.extra["client"], self.extra["nonce"], 0, self.external_port
                )
                await _udp_request(self.gateway, pmp_port, req, (0.25,))
            elif self.method == "upnp":
                await upnp_delete(self.extra["control"], self.extra["service"], self.protocol, self.external_port)
        except Exception:
            pass


class _OneShot(asyncio.DatagramProtocol):
    def __init__(self, src_ip: str) -> None:
        self.src_ip = src_ip
        self.fut: asyncio.Future[bytes] = asyncio.get_running_loop().create_future()

    def datagram_received(self, data: bytes, addr: Any) -> None:
        if str(addr[0]).split("%")[0] == self.src_ip and not self.fut.done():
            self.fut.set_result(data)

    def error_received(self, exc: Exception) -> None:
        pass


async def _udp_request(
    host: str, port: int, payload: bytes, waits: tuple[float, ...] = (0.25, 0.5, 1.0)
) -> bytes | None:
    """Send ``payload`` to ``host:port`` with retries; the first answer from that host."""
    loop = asyncio.get_running_loop()
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    sock = socket.socket(fam, socket.SOCK_DGRAM)
    sock.setblocking(False)
    try:
        sock.bind(("::" if fam == socket.AF_INET6 else "0.0.0.0", 0))
        if sys.platform == "win32":
            from .udp import _disable_connreset

            _disable_connreset(sock)
    except OSError:
        sock.close()
        return None
    proto = _OneShot(host.split("%")[0])
    transport, _ = await loop.create_datagram_endpoint(lambda: proto, sock=sock)
    try:
        dest: Any = (host, port, 0, 0) if fam == socket.AF_INET6 else (host, port)
        for w in waits:
            try:
                transport.sendto(payload, dest)
            except OSError:
                return None
            try:
                return await asyncio.wait_for(asyncio.shield(proto.fut), w)
            except asyncio.TimeoutError:
                continue
        return None
    finally:
        transport.close()


# NAT-PMP -----------------------------------------------------------------------------------


def natpmp_map_request(protocol: str, internal: int, external: int, lifetime: int) -> bytes:
    return struct.pack("!BBHHHI", 0, 1 if protocol == "udp" else 2, 0, internal, external, lifetime)


async def natpmp_external(gateway: str, port: int = 5351) -> str | None:
    """The router's public IPv4 address over NAT-PMP, or None."""
    r = await _udp_request(gateway, port, b"\x00\x00")
    if r is None or len(r) < 12 or r[1] != 128 or r[2:4] != b"\x00\x00":
        return None
    return socket.inet_ntoa(r[8:12])


async def natpmp_map(
    gateway: str, protocol: str, internal: int, lifetime: int = 3600, port: int = 5351
) -> Mapping | None:
    ext = await natpmp_external(gateway, port)
    if ext is None:
        return None
    r = await _udp_request(gateway, port, natpmp_map_request(protocol, internal, internal, lifetime))
    if r is None or len(r) < 16 or r[2:4] != b"\x00\x00":
        return None
    _, _, _, _, priv, pub, life = struct.unpack("!BBHIHHI", r[:16])
    return Mapping("natpmp", protocol, priv, ext, pub, life, gateway)


# PCP ---------------------------------------------------------------------------------------


def _v6bytes(ip: str) -> bytes:
    a = ipaddress.ip_address(ip.split("%")[0])
    if isinstance(a, ipaddress.IPv4Address):
        return b"\x00" * 10 + b"\xff\xff" + a.packed
    return a.packed


def pcp_map_request(
    protocol: str, internal: int, client_ip: str, nonce: bytes, lifetime: int = 3600, external: int = 0
) -> bytes:
    """A PCP MAP request. ``client_ip`` may be IPv4 (a NAT mapping) or IPv6 (a pinhole)."""
    suggested = b"\x00" * 16 if ":" in client_ip else b"\x00" * 10 + b"\xff\xff" + b"\x00" * 4
    return (
        struct.pack("!BBHI", 2, 1, 0, lifetime)
        + _v6bytes(client_ip)
        + nonce
        + struct.pack("!B3xHH", 17 if protocol == "udp" else 6, internal, external or internal)
        + suggested
    )


def _pcp_addr(b: bytes) -> str:
    if b[:12] == b"\x00" * 10 + b"\xff\xff":
        return socket.inet_ntoa(b[12:16])
    return socket.inet_ntop(socket.AF_INET6, b)


async def pcp_announce(gateway: str, client_ip: str, port: int = 5351) -> bool:
    """True when the router answers PCP (an ANNOUNCE request, changes nothing)."""
    req = struct.pack("!BBHI", 2, 0, 0, 0) + _v6bytes(client_ip)
    r = await _udp_request(gateway, port, req, (0.25, 0.5))
    return r is not None and len(r) >= 24 and r[0] == 2 and r[1] == 0x80


async def pcp_map(
    gateway: str, client_ip: str, protocol: str, internal: int, lifetime: int = 3600, port: int = 5351
) -> Mapping | None:
    nonce = os.urandom(12)
    r = await _udp_request(gateway, port, pcp_map_request(protocol, internal, client_ip, nonce, lifetime))
    if r is None or len(r) < 60 or r[0] != 2 or r[1] != 0x81 or r[3] != 0:
        return None
    life = struct.unpack("!I", r[4:8])[0]
    ext_port = struct.unpack("!H", r[42:44])[0]
    ext_ip = _pcp_addr(r[44:60])
    return Mapping("pcp", protocol, internal, ext_ip, ext_port, life, gateway, {"client": client_ip, "nonce": nonce})


# UPnP-IGD ----------------------------------------------------------------------------------


async def upnp_discover(local_ip: str = "0.0.0.0", wait: float = 1.5) -> list[str]:
    """SSDP M-SEARCH for internet gateways; their description URLs."""
    loop = asyncio.get_running_loop()
    found: list[str] = []

    class P(asyncio.DatagramProtocol):
        def datagram_received(self, data: bytes, addr: Any) -> None:
            for line in data.decode(errors="replace").splitlines():
                if line.lower().startswith("location:"):
                    url = line.split(":", 1)[1].strip()
                    if url not in found:
                        found.append(url)

        def error_received(self, exc: Exception) -> None:
            pass

    try:
        transport, _ = await loop.create_datagram_endpoint(P, local_addr=(local_ip, 0), family=socket.AF_INET)
    except OSError:
        return []
    try:
        for _ in range(2):
            for st in _IGD_TARGETS:
                msg = f'M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: "ssdp:discover"\r\nMX: 1\r\nST: {st}\r\n\r\n'
                try:
                    transport.sendto(msg.encode(), SSDP_ADDR)
                except OSError:
                    pass
            await asyncio.sleep(wait / 2)
            if found:
                break
    finally:
        transport.close()
    return found


async def _http(
    url: str, body: bytes | None = None, headers: dict[str, str] | None = None, timeout: float = 3.0
) -> tuple[int, str]:
    u = urlparse(url)
    host = u.hostname or ""
    port = u.port or 80
    path = u.path or "/"
    if u.query:
        path += "?" + u.query
    r, w = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
    try:
        method = "POST" if body is not None else "GET"
        lines = [f"{method} {path} HTTP/1.0", f"Host: {host}:{port}", "Connection: close"]
        for k, v in (headers or {}).items():
            lines.append(f"{k}: {v}")
        if body is not None:
            lines.append(f"Content-Length: {len(body)}")
        w.write(("\r\n".join(lines) + "\r\n\r\n").encode() + (body or b""))
        await w.drain()
        data = await asyncio.wait_for(r.read(1 << 20), timeout)
    finally:
        w.close()
    text = data.decode(errors="replace")
    m = re.match(r"HTTP/\d\.\d (\d+)", text)
    status = int(m.group(1)) if m else 0
    return status, text.split("\r\n\r\n", 1)[-1]


def _tag(xml: str, name: str) -> str | None:
    m = re.search(rf"<(?:\w+:)?{name}>\s*(.*?)\s*</(?:\w+:)?{name}>", xml, re.S)
    return m.group(1) if m else None


async def upnp_service(location: str) -> tuple[str, str] | None:
    """(control URL, service type) of the WAN connection service in a device description."""
    status, xml = await _http(location)
    if status != 200:
        return None
    base = _tag(xml, "URLBase") or location
    for block in re.findall(r"<service>(.*?)</service>", xml, re.S):
        st = _tag(block, "serviceType") or ""
        if "WANIPConnection" in st or "WANPPPConnection" in st:
            ctrl = _tag(block, "controlURL")
            if ctrl:
                return urljoin(base, ctrl), st
    return None


async def _soap(control: str, service: str, action: str, args: str) -> tuple[int, str]:
    body = (
        '<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
        's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>'
        f'<u:{action} xmlns:u="{service}">{args}</u:{action}></s:Body></s:Envelope>'
    ).encode()
    return await _http(
        control, body, {"Content-Type": 'text/xml; charset="utf-8"', "SOAPAction": f'"{service}#{action}"'}
    )


async def upnp_external_ip(control: str, service: str) -> str | None:
    status, xml = await _soap(control, service, "GetExternalIPAddress", "")
    return _tag(xml, "NewExternalIPAddress") if status == 200 else None


async def upnp_add(control: str, service: str, local_ip: str, protocol: str, port: int, lifetime: int = 3600) -> bool:
    args = (
        f"<NewRemoteHost></NewRemoteHost><NewExternalPort>{port}</NewExternalPort>"
        f"<NewProtocol>{protocol.upper()}</NewProtocol><NewInternalPort>{port}</NewInternalPort>"
        f"<NewInternalClient>{local_ip}</NewInternalClient><NewEnabled>1</NewEnabled>"
        f"<NewPortMappingDescription>punchy</NewPortMappingDescription>"
        f"<NewLeaseDuration>{lifetime}</NewLeaseDuration>"
    )
    status, _ = await _soap(control, service, "AddPortMapping", args)
    if status != 200 and lifetime:
        # some IGDs accept only permanent leases
        status, _ = await _soap(control, service, "AddPortMapping", args.replace(f">{lifetime}<", ">0<"))
    return status == 200


async def upnp_delete(control: str, service: str, protocol: str, port: int) -> None:
    args = f"<NewRemoteHost></NewRemoteHost><NewExternalPort>{port}</NewExternalPort><NewProtocol>{protocol.upper()}</NewProtocol>"
    await _soap(control, service, "DeletePortMapping", args)


async def upnp_map(local_ip: str, ports: list[tuple[str, int]], wait: float = 1.5) -> list[Mapping]:
    out: list[Mapping] = []
    for loc in await upnp_discover(local_ip, wait):
        try:
            svc = await upnp_service(loc)
            if svc is None:
                continue
            control, service = svc
            ext = await upnp_external_ip(control, service)
            if not ext:
                continue
            for proto, port in ports:
                if await upnp_add(control, service, local_ip, proto, port):
                    out.append(
                        Mapping("upnp", proto, port, ext, port, 3600, loc, {"control": control, "service": service})
                    )
            if out:
                return out
        except (OSError, asyncio.TimeoutError):
            continue
    return out


# IPv6 gateway --------------------------------------------------------------------------------


def default_gateway6() -> str | None:
    """The IPv6 default router (``fe80::...%scope`` usually), or None."""
    try:
        if sys.platform.startswith("linux"):
            with open("/proc/net/ipv6_route") as f:
                for line in f:
                    p = line.split()
                    if len(p) >= 10 and p[0] == "0" * 32 and p[1] == "00" and p[4] != "0" * 32:
                        ip = socket.inet_ntop(socket.AF_INET6, bytes.fromhex(p[4]))
                        if ip.startswith("fe80"):
                            ip += "%" + p[9]
                        return ip
        elif sys.platform == "win32":
            return _gateway6_windows()
    except Exception:
        return None
    return None


def _gateway6_windows() -> str | None:
    import ctypes

    iphlp = ctypes.windll.iphlpapi  # type: ignore[attr-defined]
    dest = (ctypes.c_ubyte * 28)()
    struct.pack_into("<H", dest, 0, socket.AF_INET6)
    dest[8:24] = list(socket.inet_pton(socket.AF_INET6, "2001:4860:4860::8888"))
    row = (ctypes.c_ubyte * 128)()
    src = (ctypes.c_ubyte * 28)()
    if iphlp.GetBestRoute2(None, 0, None, ctypes.byref(dest), 0, ctypes.byref(row), ctypes.byref(src)) != 0:
        return None
    raw = bytes(row)
    # MIB_IPFORWARD_ROW2: LUID(8) ifindex(4) prefix(SOCKADDR_INET 28 + len 1, padded to 32) next hop
    nh = raw[44:72]
    if struct.unpack_from("<H", nh, 0)[0] != socket.AF_INET6:
        return None
    addr = nh[8:24]
    if addr == b"\x00" * 16:
        return None
    scope = struct.unpack_from("<I", nh, 24)[0]
    ip = socket.inet_ntop(socket.AF_INET6, addr)
    return f"{ip}%{scope}" if ip.startswith("fe80") and scope else ip


# all at once -------------------------------------------------------------------------------


async def map_ports(
    local_ip: str | None,
    gateways: list[str],
    ports: list[tuple[str, int]],
    *,
    pmp_port: int = 5351,
    upnp: bool = True,
    local_ip6: str | None = None,
    gateway6: str | None = None,
    on_mapping: Any = None,
) -> list[Mapping]:
    """Try NAT-PMP, PCP (IPv4 and IPv6) and UPnP at once; every mapping that worked.

    ``on_mapping`` is called with each mapping as it arrives, so candidates can trickle.
    """
    out: list[Mapping] = []

    def got(m: Mapping | None) -> None:
        if m is None:
            return
        if any(
            x.method == m.method
            and x.protocol == m.protocol
            and x.external_ip == m.external_ip
            and x.external_port == m.external_port
            for x in out
        ):
            return
        out.append(m)
        if on_mapping is not None:
            on_mapping(m)

    async def pmp(gw: str) -> None:
        if await natpmp_external(gw, pmp_port) is None:
            return
        for proto, port in ports:
            got(await natpmp_map(gw, proto, port, port=pmp_port))

    async def pcp(gw: str, client: str) -> None:
        for proto, port in ports:
            m = await pcp_map(gw, client, proto, port, port=pmp_port)
            if m is None:
                return
            got(m)

    async def up() -> None:
        for m in await upnp_map(local_ip or "0.0.0.0", ports):
            got(m)

    jobs: list[Any] = []
    if local_ip:
        for gw in gateways[:3]:
            jobs.append(pmp(gw))
            jobs.append(pcp(gw, local_ip))
        if upnp:
            jobs.append(up())
    if local_ip6 and gateway6:
        jobs.append(pcp(gateway6, local_ip6))
    if jobs:
        await asyncio.gather(*jobs, return_exceptions=True)
    return out
