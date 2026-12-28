"""Same-network discovery methods: find the peer's address on the LAN without any server.

* SSDP (UPnP discovery, 239.255.255.250:1900) and WS-Discovery (port 3702): each peer answers
  searches for its own session id with its TCP address; the other side searches.
* LLMNR (224.0.0.252:5355) and NetBIOS name queries (UDP 137): the OS of the peer answers for
  its host name, which travels in the offer.
* mDNS: ``<host>.local`` resolution through the OS, and DNS-SD (Bonjour) through ``zeroconf``.
* ICMP echo: reachability only (the peer's kernel answers; no data path).

Every finder returns candidate addresses; the caller then opens an ordinary TCP path to them.
"""

from __future__ import annotations

import asyncio
import os
import random
import socket
import struct
import sys
import time
from collections.abc import Callable
from typing import Any

from . import _preload, netinfo

SSDP_GROUP = "239.255.255.250"
SSDP_PORT = 1900
WSD_PORT = 3702
LLMNR_GROUP = "224.0.0.252"
LLMNR_PORT = 5355
NBNS_PORT = 137
MCAST4 = "239.255.77.77"
MCAST6 = "ff02::7a7a"
SSDP_ST = "urn:punchy:service:peer:1"
MDNS_TYPE = "_punchy._tcp.local."
_WSD_NS = (
    'xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
    'xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" '
    'xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery"'
)


def _uuid() -> str:
    h = os.urandom(16).hex()
    return f"{h[:8]}-{h[8:12]}-4{h[13:16]}-a{h[17:20]}-{h[20:32]}"


# multicast membership on the main sockets -------------------------------------------------------


def join_multicast4(sock: socket.socket, group: str = MCAST4) -> int:
    """Join ``group`` on every local IPv4 interface; how many joins worked."""
    n = 0
    for a in netinfo.local_addresses(include_loopback=True):
        if a.family != socket.AF_INET:
            continue
        try:
            sock.setsockopt(
                socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton(group) + socket.inet_aton(a.ip)
            )
            n += 1
        except OSError:
            pass
    try:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 1)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
    except OSError:
        pass
    return n


def join_multicast6(sock: socket.socket, group: str = MCAST6) -> int:
    """Join the link-local ``group`` on every interface with a link-local address."""
    n = 0
    raw = socket.inet_pton(socket.AF_INET6, group)
    for scope in netinfo.link_local_scopes() or [0]:
        try:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, raw + struct.pack("@I", scope))
            n += 1
        except OSError:
            pass
    try:
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_LOOP, 1)
    except OSError:
        pass
    return n


# SSDP and WS-Discovery responders ---------------------------------------------------------------


class SearchResponder(asyncio.DatagramProtocol):
    """Answers SSDP M-SEARCH and WS-Discovery Probe messages that name ``sid``."""

    def __init__(self, sid: str, tcp_port: int, kind: str) -> None:
        self.sid = sid
        self.tcp_port = tcp_port
        self.kind = kind
        self.transport: asyncio.DatagramTransport | None = None
        self.answered = 0

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def _my_ip_for(self, peer_ip: str) -> str:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect((peer_ip, 9))
            ip: str = s.getsockname()[0]
            return ip
        except OSError:
            return netinfo.primary_ipv4() or "127.0.0.1"
        finally:
            s.close()

    def datagram_received(self, data: bytes, addr: Any) -> None:
        text = data.decode("utf-8", "replace")
        if self.transport is None:
            return
        if self.kind == "ssdp":
            if not text.startswith("M-SEARCH") or f"X-PUNCHY-TARGET: {self.sid}" not in text:
                return
            ip = self._my_ip_for(addr[0])
            reply = (
                f"HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=60\r\nST: {SSDP_ST}\r\n"
                f"USN: uuid:punchy-{self.sid}::{SSDP_ST}\r\nLOCATION: http://{ip}:{self.tcp_port}/\r\n"
                f"X-PUNCHY-FROM: {self.sid}\r\n\r\n"
            )
        else:
            if "Probe>" not in text or "ProbeMatches" in text or f"punchy:Peer-{self.sid}" not in text:
                return
            ip = self._my_ip_for(addr[0])
            reply = (
                f'<?xml version="1.0" encoding="utf-8"?><s:Envelope {_WSD_NS}><s:Header>'
                "<a:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/ProbeMatches</a:Action>"
                f"<a:MessageID>urn:uuid:{_uuid()}</a:MessageID></s:Header><s:Body><d:ProbeMatches>"
                f"<d:ProbeMatch><d:Types>punchy:Peer-{self.sid}</d:Types>"
                f"<d:XAddrs>http://{ip}:{self.tcp_port}/</d:XAddrs></d:ProbeMatch></d:ProbeMatches>"
                "</s:Body></s:Envelope>"
            )
        try:
            self.transport.sendto(reply.encode(), addr)
            self.answered += 1
        except OSError:
            pass

    def error_received(self, exc: Exception) -> None:
        pass


async def start_responder(sid: str, tcp_port: int, kind: str) -> asyncio.DatagramTransport:
    """Listen on the SSDP (``kind="ssdp"``) or WS-Discovery (``"wsd"``) port; raises OSError."""
    loop = asyncio.get_running_loop()
    port = SSDP_PORT if kind == "ssdp" else WSD_PORT
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            try:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            except OSError:
                pass
        s.bind(("", port))
        if join_multicast4(s, SSDP_GROUP) == 0:
            raise OSError("could not join 239.255.255.250")
        s.setblocking(False)
    except BaseException:
        s.close()
        raise
    t, _ = await loop.create_datagram_endpoint(lambda: SearchResponder(sid, tcp_port, kind), sock=s)
    return t


def _http_hostport(text: str) -> tuple[str, int] | None:
    i = text.find("http://")
    if i < 0:
        return None
    rest = text[i + 7 :]
    hp = ""
    for ch in rest:
        if ch.isdigit() or ch in ".:":
            hp += ch
        else:
            break
    if hp.count(":") != 1:
        return None
    h, p = hp.split(":")
    try:
        return h, int(p)
    except ValueError:
        return None


async def search(kind: str, target_sid: str, timeout: float = 4.0) -> list[tuple[str, int]]:
    """Search the LAN for the peer ``target_sid``; the TCP addresses it answered with."""
    loop = asyncio.get_running_loop()
    port = SSDP_PORT if kind == "ssdp" else WSD_PORT
    found: list[tuple[str, int]] = []
    done = loop.create_future()

    class P(asyncio.DatagramProtocol):
        def datagram_received(self, data: bytes, addr: Any) -> None:
            text = data.decode("utf-8", "replace")
            ok = (
                (f"X-PUNCHY-FROM: {target_sid}" in text)
                if kind == "ssdp"
                else ("ProbeMatches" in text and f"punchy:Peer-{target_sid}" in text)
            )
            if not ok:
                return
            hp = _http_hostport(text.split("LOCATION:", 1)[-1] if kind == "ssdp" else text.split("XAddrs>", 1)[-1])
            if hp and hp not in found:
                found.append(hp)
                if not done.done():
                    done.set_result(None)

        def error_received(self, exc: Exception) -> None:
            pass

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", 0))
    s.setblocking(False)
    try:
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 1)
    except OSError:
        pass
    t, _ = await loop.create_datagram_endpoint(P, sock=s)
    if kind == "ssdp":
        msg = (
            f'M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: "ssdp:discover"\r\nMX: 1\r\n'
            f"ST: {SSDP_ST}\r\nX-PUNCHY-TARGET: {target_sid}\r\n\r\n"
        ).encode()
    else:
        msg = (
            f'<?xml version="1.0" encoding="utf-8"?><s:Envelope {_WSD_NS}><s:Header>'
            "<a:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</a:Action>"
            f"<a:MessageID>urn:uuid:{_uuid()}</a:MessageID>"
            "<a:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</a:To></s:Header><s:Body>"
            f"<d:Probe><d:Types>punchy:Peer-{target_sid}</d:Types></d:Probe></s:Body></s:Envelope>"
        ).encode()
    try:
        end = loop.time() + timeout
        while loop.time() < end and not found:
            try:
                t.sendto(msg, (SSDP_GROUP, port))
            except OSError:
                pass
            try:
                await asyncio.wait_for(asyncio.shield(done), 0.5)
            except asyncio.TimeoutError:
                pass
        if found:
            await asyncio.sleep(0.1)
        return found
    finally:
        t.close()


# LLMNR and NetBIOS name queries -----------------------------------------------------------------


def _dns_name(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        b = label.encode("idna")[:63]
        out += bytes([len(b)]) + b
    return out + b"\x00"


def llmnr_query(name: str, qtype: int = 1) -> tuple[int, bytes]:
    tid = random.randint(0, 0xFFFF)
    return tid, struct.pack("!HHHHHH", tid, 0, 1, 0, 0, 0) + _dns_name(name) + struct.pack("!HH", qtype, 1)


def _skip_name(d: bytes, i: int) -> int:
    while i < len(d):
        ln = d[i]
        if ln == 0:
            return i + 1
        if ln & 0xC0 == 0xC0:
            return i + 2
        i += 1 + ln
    return i


def parse_dns_answers(d: bytes, tid: int) -> list[str]:
    """IPv4/IPv6 addresses in the answer section of a DNS-format reply (LLMNR, mDNS)."""
    if len(d) < 12:
        return []
    rid, flags, qd, an = struct.unpack("!HHHH", d[:8])
    if rid != tid or not flags & 0x8000:
        return []
    i = 12
    for _ in range(qd):
        i = _skip_name(d, i) + 4
    out: list[str] = []
    for _ in range(an):
        i = _skip_name(d, i)
        if i + 10 > len(d):
            break
        typ, _cls, _ttl, rdlen = struct.unpack("!HHIH", d[i : i + 10])
        i += 10
        rd = d[i : i + rdlen]
        i += rdlen
        if typ == 1 and rdlen == 4:
            out.append(socket.inet_ntoa(rd))
        elif typ == 28 and rdlen == 16:
            out.append(socket.inet_ntop(socket.AF_INET6, rd))
    return out


def nbns_encode(name: str) -> bytes:
    raw = name.upper()[:15].ljust(15).encode("ascii", "replace") + b"\x00"
    enc = bytearray()
    for b in raw:
        enc.append(ord("A") + (b >> 4))
        enc.append(ord("A") + (b & 0x0F))
    return b"\x20" + bytes(enc) + b"\x00"


def nbns_query(name: str) -> tuple[int, bytes]:
    tid = random.randint(0, 0xFFFF)
    return tid, struct.pack("!HHHHHH", tid, 0x0110, 1, 0, 0, 0) + nbns_encode(name) + struct.pack("!HH", 0x20, 1)


def parse_nbns(d: bytes, tid: int) -> list[str]:
    if len(d) < 12:
        return []
    rid, flags, _qd, an = struct.unpack("!HHHH", d[:8])
    if rid != tid or not flags & 0x8000 or an < 1:
        return []
    i = _skip_name(d, 12)
    if i + 10 > len(d):
        return []
    _typ, _cls, _ttl, rdlen = struct.unpack("!HHIH", d[i : i + 10])
    i += 10
    out = []
    for j in range(0, rdlen - 5, 6):
        out.append(socket.inet_ntoa(d[i + j + 2 : i + j + 6]))
    return out


async def _query(
    dests: list[tuple[str, int]],
    payload: bytes,
    parse: Callable[[bytes], list[str]],
    timeout: float,
    broadcast: bool = False,
) -> list[str]:
    loop = asyncio.get_running_loop()
    found: list[str] = []
    done = loop.create_future()

    class P(asyncio.DatagramProtocol):
        def datagram_received(self, data: bytes, addr: Any) -> None:
            for ip in parse(data):
                if ip not in found:
                    found.append(ip)
            if found and not done.done():
                done.set_result(None)

        def error_received(self, exc: Exception) -> None:
            pass

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", 0))
    s.setblocking(False)
    if broadcast:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    try:
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 1)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
    except OSError:
        pass
    t, _ = await loop.create_datagram_endpoint(P, sock=s)
    try:
        end = loop.time() + timeout
        while loop.time() < end and not found:
            for d in dests:
                try:
                    t.sendto(payload, d)
                except OSError:
                    pass
            try:
                await asyncio.wait_for(asyncio.shield(done), 0.5)
            except asyncio.TimeoutError:
                pass
        return found
    finally:
        t.close()


async def llmnr_resolve(name: str, timeout: float = 3.0) -> list[str]:
    """Resolve a host name by LLMNR (the peer's OS answers if LLMNR is on)."""
    tid, q = llmnr_query(name.split(".")[0])
    return await _query([(LLMNR_GROUP, LLMNR_PORT)], q, lambda d: parse_dns_answers(d, tid), timeout)


async def netbios_resolve(name: str, extra: list[str] | None = None, timeout: float = 3.0) -> list[str]:
    """Resolve a NetBIOS name by broadcast (and unicast to ``extra`` addresses)."""
    tid, q = nbns_query(name.split(".")[0])
    dests = [(b, NBNS_PORT) for b in netinfo.broadcast_addresses()] + [(ip, NBNS_PORT) for ip in extra or []]
    return await _query(dests, q, lambda d: parse_nbns(d, tid), timeout, broadcast=True)


async def mdns_name_resolve(host: str, timeout: float = 4.0) -> list[str]:
    """Resolve ``<host>.local`` through the operating system's mDNS resolver."""
    loop = asyncio.get_running_loop()
    name = host if host.endswith(".local") else f"{host.split('.')[0]}.local"
    try:
        infos = await asyncio.wait_for(loop.getaddrinfo(name, None, type=socket.SOCK_STREAM), timeout)
    except (OSError, asyncio.TimeoutError):
        return []
    out: list[str] = []
    for info in infos:
        ip = str(info[4][0]).split("%")[0]
        if ip not in out:
            out.append(ip)
    return out


# Bonjour / DNS-SD (zeroconf) --------------------------------------------------------------------


class Bonjour:
    """Registers this peer as ``<sid>._punchy._tcp.local.`` and looks up the peer's instance."""

    def __init__(self) -> None:
        self.azc: Any = None
        self.info: Any = None

    async def register(self, sid: str, port: int, ips: list[str]) -> None:
        # zeroconf is imported on punchy's import thread, so the event loop never waits for it
        await _preload.load("zeroconf.asyncio")
        from zeroconf import ServiceInfo
        from zeroconf.asyncio import AsyncZeroconf

        self.azc = AsyncZeroconf()
        addrs = [socket.inet_pton(socket.AF_INET6 if ":" in ip else socket.AF_INET, ip) for ip in ips]
        self.info = ServiceInfo(
            MDNS_TYPE,
            f"{sid}.{MDNS_TYPE}",
            addresses=addrs,
            port=port,
            properties={"v": "1"},
            server=f"punchy-{sid}.local.",
        )
        await self.azc.async_register_service(self.info, allow_name_change=True)

    async def lookup(self, sid: str, timeout: float = 4.0) -> list[tuple[str, int]]:
        from zeroconf.asyncio import AsyncServiceInfo

        if self.azc is None:
            return []
        info = AsyncServiceInfo(MDNS_TYPE, f"{sid}.{MDNS_TYPE}")
        if not await info.async_request(self.azc.zeroconf, int(timeout * 1000)):
            return []
        return [(ip, int(info.port or 0)) for ip in info.parsed_addresses()]

    async def close(self) -> None:
        if self.azc is not None:
            try:
                if self.info is not None:
                    await self.azc.async_unregister_service(self.info)
                await self.azc.async_close()
            except Exception:
                pass
            self.azc = None


# ICMP echo ---------------------------------------------------------------------------------------


def _icmp_windows(dst: str, payload: bytes, timeout: float) -> float | None:
    import ctypes
    from ctypes import wintypes

    iphlp = ctypes.windll.iphlpapi  # type: ignore[attr-defined]
    iphlp.IcmpCreateFile.restype = wintypes.HANDLE
    iphlp.IcmpCloseHandle.argtypes = [wintypes.HANDLE]
    h = iphlp.IcmpCreateFile()
    if not h or h == wintypes.HANDLE(-1).value:
        return None
    try:
        buf = ctypes.create_string_buffer(64 + len(payload) + 8 + 64)
        dest = struct.unpack("<I", socket.inet_aton(dst))[0]
        iphlp.IcmpSendEcho.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.WORD,
            ctypes.c_void_p,
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.DWORD,
        ]
        n = iphlp.IcmpSendEcho(h, dest, payload, len(payload), None, buf, len(buf), int(timeout * 1000))
        if n <= 0:
            return None
        status = struct.unpack_from("<I", buf.raw, 4)[0]
        rtt_ms = struct.unpack_from("<I", buf.raw, 8)[0]
        if status != 0:
            return None
        return max(rtt_ms, 0.1) / 1000.0
    finally:
        iphlp.IcmpCloseHandle(h)


def _icmp_dgram(dst: str, payload: bytes, timeout: float) -> float | None:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)
    try:
        s.settimeout(timeout)
        ident = random.randint(0, 0xFFFF)
        pkt = struct.pack("!BBHHH", 8, 0, 0, ident, 1) + payload
        csum = 0
        for i in range(0, len(pkt) - 1, 2):
            csum += (pkt[i] << 8) + pkt[i + 1]
        if len(pkt) % 2:
            csum += pkt[-1] << 8
        csum = (csum >> 16) + (csum & 0xFFFF)
        csum = ~(csum + (csum >> 16)) & 0xFFFF
        pkt = pkt[:2] + struct.pack("!H", csum) + pkt[4:]
        t0 = time.perf_counter()
        s.sendto(pkt, (dst, 0))
        while True:
            data, _ = s.recvfrom(2048)
            if data[:1] == b"\x00" and data.endswith(payload):
                return time.perf_counter() - t0
    except OSError:
        return None
    finally:
        s.close()


async def icmp_echo(dst: str, payload: bytes = b"punchy", timeout: float = 2.0) -> float | None:
    """Ping ``dst`` without admin rights (IcmpSendEcho on Windows, a ping socket elsewhere).

    Returns the round-trip time, or None (no answer, or the OS forbids unprivileged ping).
    """
    if ":" in dst:
        return None
    fn = _icmp_windows if sys.platform == "win32" else _icmp_dgram
    try:
        return await asyncio.get_running_loop().run_in_executor(None, fn, dst, payload, timeout)
    except (OSError, ValueError, AttributeError, TypeError):
        return None
