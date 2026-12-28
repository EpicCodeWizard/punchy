# punchy

[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18912/badge)](https://www.bestpractices.dev/projects/18912)

punchy is a Python library that connects two programs directly (peer to peer) and gives them an encrypted link for messages, streams and datagrams.

Each side makes an offer, and you carry the offers across any way you like. `connect()` then starts all 54 connection methods at the same time. They cover LAN, IPv6, LAN discovery, router port mapping, UDP and TCP hole punching, port prediction, birthday probing, TLS/HTTP/WebSocket wrappers, QUIC and WebRTC.

The first path that works carries the rest of the setup. Each working method is then speed tested, and the link moves to the fastest.

When a path drops, traffic moves to the next one without losing data. Every path is end-to-end encrypted and authenticated.

## Install

```bash
pip install punchy
```

Python 3.10 or newer, on Windows, macOS or Linux. punchy depends on `cryptography`, `ifaddr`, `aioquic` (QUIC), `aiortc` (WebRTC) and `zeroconf` (Bonjour), so QUIC, WebRTC and mDNS work out of the box, plus `rich` for the `punchy` command's live speed test display (the library itself never imports it).

`pip install punchy` installs from prebuilt wheels on Windows (x64 and ARM64), macOS (Apple Silicon and Intel) and Linux (x86-64 and ARM64, glibc 2.28 or newer), with no compiler needed. CI checks this on every push. On Intel Macs and older macOS versions, punchy asks for the last release of `cryptography`, `zeroconf` and PyAV that still ships a wheel for that machine. With Python 3.14 on macOS 12 or older (Apple Silicon) or macOS 10.15 or older (Intel), no PyAV wheel exists, so WebRTC is skipped and the other methods still run. On Windows ARM64 and Alpine, `google-crc32c` (used by WebRTC) has no wheel and installs its pure Python build, which needs no compiler either.

Optional extras:

| Extra | Adds |
|---|---|
| `punchy[qr]` | Offers as QR codes (`segno`) |
| `punchy[acoustic]` | Offers over sound (`numpy`, `sounddevice`; the ggwave protocol is built in, so no compiler is needed) |
| `punchy[uvloop]` | The uvloop event loop on macOS and Linux |
| `punchy[all]` | All of the above |

Every extra installs from wheels too. On Linux, `sounddevice` uses the system PortAudio library (`libportaudio2` on Debian and Ubuntu, `portaudio` on Fedora, Arch and Alpine); Windows and macOS wheels include it.

## Quick start

Two terminals, on one machine or two:

```bash
pip install punchy
punchy chat
```

Each side prints an offer string. Paste each into the other terminal, and the link connects. Both sides then run one shared speed test and watch it live: a line per method appears as its test starts, with a bar and the bytes sent up, then down, and the lines above update in place until each shows its latency and up and down Mbit/s (or why it failed). Then both print the same table of the top 5 methods (latency, throughput, transport) and the method the link picked, and the chat starts (type `/top` to test again, with the same display). When the output is not a terminal, each method gets a plain line when its test starts and one when it ends:

```text
speed testing every working method...
  udp-host       started
  tcp-host       started
  udp-host       done     0.21 ms  up  812.3 Mbit/s  down  790.1 Mbit/s
  tls            started
  tcp-host       done     0.24 ms  up  655.0 Mbit/s  down  641.8 Mbit/s
  tls            failed: no echo answer
```

The same flow in your own code:

```python
import asyncio
import punchy

async def main():
    link = punchy.Link()                     # options as kwargs, e.g. debug=True, methods=..., timeout=10
    offer = await link.generate_offer()      # -> Offer (.to_string(), Offer.from_string(), .to_qr())
    print(offer.to_string())                 # deliver this to the peer, get theirs back
    remote_offer = input("peer offer: ")
    await link.connect(remote_offer)         # tries every method in parallel; returns as soon as one path works
    report = await link.test_methods()       # speed tests every method; test_methods(methods=[...]) for a subset
                                             # on_progress=print shows each test as it starts, moves and ends
    print(link.is_connected)                 # True
    for row in link.top(5):                  # top 5: method, latency ms, throughput Mbit/s, transport (udp/tcp)
        print(row)
    await link.send(b"reliable")             # reliable: ordered, retransmitted, survives path switches
    await link.send_datagram(b"fast")        # unreliable: lowest latency, may be lost or reordered
    data = await link.recv()
    dg = await link.recv_datagram()
    await link.close()                       # Link is also an async context manager

asyncio.run(main())
```

Run the same program on the other machine, swap the two printed offers, and both sides connect.

The same API without asyncio:

```python
from punchy.sync import Link

link = Link()
offer = link.generate_offer()
link.connect(their_offer)
link.send(b"hello")
print(link.recv(timeout=5))
link.close()
```

## How a connect works

1. **Offer.** `generate_offer()` binds one UDP socket per address family, plus a TCP listener and a TLS listener. It gathers candidates on every interface: IPv4, IPv6 global, ULA and link-local, and any VPN or hotspot network the machine is on. It asks STUN for the public address and the NAT type, and asks the router for port mappings. It also starts the LAN discovery responders. The offer bundles:
   - the peer id (an X25519 key) and the optional identity signature
   - every candidate (host, STUN-mapped, router-mapped, relayed)
   - the NAT type and port predictions
   - listener ports, including the simultaneous-open port
   - TLS and QUIC certificate fingerprints, and the WebRTC SDP offer if it is ready by then
   - capabilities

   The string form is versioned, compressed and URL-safe, about 1 to 2 KB.
2. **Race.** `connect(remote_offer)` starts every method at once. UDP checks retransmit at 0, 50, 100, 200 ms and onward. TCP dials every candidate. Discovery, wrappers, hole punching, QUIC and WebRTC run in parallel.
3. **First path.** The first verified path makes the link usable, and `connect` returns. That path then carries the rest of the setup: late candidates, port predictions, the WebRTC offer and answer, and the speed-test verdict. It also carries the address the peer saw this side at, which works as a reflexive address without STUN.
4. **Speed test.** One side (the higher peer id) measures each working method's best path. It takes the median of 5 echoes for latency and times 2 MB of goodput. It moves the link to the fastest and tells the peer, so both sides send on the same path. Paths within 10% throughput of each other are ordered by latency. A path only replaces the current one if it is at least 10% faster.
5. **Background.** Every path gets keepalives. If the active path stops acknowledging, traffic moves to the next one at once. If every path drops, the link re-races all methods for `recover_time` seconds. Failed methods are retried, and paths re-measured, every `retest_interval` seconds.

QUIC, WebRTC and Bonjour are on by default. Their libraries (`aioquic`, `aiortc`, `zeroconf`) load on a background thread, and WebRTC builds its SDP offer in the background, so none of them delays the offer or the first path. Exactly one side is the WebRTC offerer: the lower peer id. Its SDP offer rides in its offer when it is ready in time, and otherwise follows over the first path, like the answer. WebRTC then joins after the first path and still takes part in the speed test. Pass `quic=False` or `webrtc=False` to leave them out.

## Methods

Every method, in the order punchy lists them. Each one runs in parallel with the others.

| Method | Runs on | What it does | Default |
|---|---|---|---|
| `udp-host` | udp | UDP to the peer's private IPv4 address | on |
| `udp-ll` | udp | UDP to the peer's IPv6 link-local address, tried on each local interface | on |
| `udp-ipv6` | udp | UDP to the peer's global or ULA IPv6 address (firewalls open by simultaneous send) | on |
| `udp-public` | udp | UDP to a public IPv4 address bound on the peer's own interface | on |
| `udp-overlay` | udp | UDP to the peer's overlay VPN address (CGNAT 100.64/10 range, fd7a:115c:a1e0::/48) | off (external data path) |
| `udp-teredo` | udp | UDP to the peer's Teredo IPv6 address | off (external data path) |
| `udp-upnp` | udp | UDP to a port the peer mapped on its router with UPnP-IGD | on |
| `udp-natpmp` | udp | UDP to a port the peer mapped on its router with NAT-PMP | on |
| `udp-pcp` | udp | UDP to a port (or IPv6 pinhole) the peer opened on its router with PCP | on |
| `udp-srflx` | udp | UDP hole punch to the peer's STUN-mapped address (simultaneous send) | on |
| `udp-hairpin` | udp | UDP to the peer's public address through a shared NAT (hairpin) | on |
| `udp-prflx` | udp | UDP to where the peer's packets actually came from (peer-reflexive) | on |
| `udp-predict` | udp | UDP hole punch with port prediction (sequential symmetric NAT) | on |
| `udp-birthday` | udp | UDP birthday-paradox spray over many ports (symmetric NAT) | on |
| `bcast` | udp | UDP check to the limited broadcast 255.255.255.255; the peer answers from its real address | on |
| `dbcast` | udp | UDP check to each local subnet's directed broadcast | on |
| `mcast4` | udp | UDP check to the IPv4 multicast group 239.255.77.77 | on |
| `mcast6` | udp | UDP check to the IPv6 link-local multicast group ff02::7a7a | on |
| `tcp-host` | tcp | TCP to the peer's private IPv4 address | on |
| `tcp-ll` | tcp | TCP to the peer's IPv6 link-local address | on |
| `tcp-ipv6` | tcp | TCP to the peer's global or ULA IPv6 address | on |
| `tcp-public` | tcp | TCP to a public IPv4 address bound on the peer's own interface | on |
| `tcp-overlay` | tcp | TCP to the peer's overlay VPN address | off (external data path) |
| `tcp-teredo` | tcp | TCP to the peer's Teredo IPv6 address | off (external data path) |
| `tcp-upnp` | tcp | TCP to a port the peer mapped with UPnP-IGD | on |
| `tcp-natpmp` | tcp | TCP to a port the peer mapped with NAT-PMP | on |
| `tcp-pcp` | tcp | TCP to a port the peer mapped with PCP | on |
| `tcp-pp` | tcp | TCP to the peer's public IP and its local TCP port (port-preserving NAT) | on |
| `tcp-hairpin` | tcp | TCP to the peer's public address through a shared NAT (hairpin) | on |
| `tcp-simopen` | tcp | TCP simultaneous open (TCP hole punch) from the listening port | on |
| `tcp-lowttl` | tcp | TCP simultaneous open with a low-TTL first SYN that only opens the local NAT | on |
| `tcp-inbound` | tcp | TCP connection the peer opened to this side's listener | on |
| `tfo` | tcp | TCP with TCP Fast Open switched on (data in the SYN where the OS supports it) | on |
| `bonjour` | tcp | mDNS/DNS-SD service discovery (zeroconf), then TCP | on |
| `mdnsname` | tcp | mDNS <host>.local resolution by the OS, then TCP | on |
| `llmnr` | tcp | LLMNR name query (224.0.0.252:5355), then TCP | on |
| `netbios` | tcp | NetBIOS name query (UDP 137 broadcast), then TCP | on |
| `ssdp` | tcp | SSDP (UPnP discovery) search for the peer, then TCP | on |
| `wsd` | tcp | WS-Discovery probe for the peer, then TCP | on |
| `tls` | tcp | TLS over TCP with a pinned self-signed certificate | on |
| `http` | tcp | HTTP/1.1 request upgraded to the punchy protocol | on |
| `https` | tcp | HTTP/1.1 upgrade inside TLS, pinned certificate | on |
| `ws` | tcp | WebSocket (binary messages) | on |
| `wss` | tcp | WebSocket over TLS, pinned certificate | on |
| `quic` | quic | QUIC stream on a verified LAN UDP path, reusing its socket | on (`quic=False` turns it off) |
| `quicdg` | quic | QUIC DATAGRAM frames (RFC 9221) on the QUIC path | on (`quic=False` turns it off) |
| `quic-punch` | quic | QUIC stream on a hole-punched UDP path, reusing its socket | on (`quic=False` turns it off) |
| `webrtc` | webrtc | WebRTC data channel, reliable and ordered (aiortc ICE, STUN unless disabled) | on (`webrtc=False` turns it off) |
| `webrtcu` | webrtc | WebRTC data channel, unreliable and unordered | on (`webrtc=False` turns it off) |
| `icmp` | icmp | ICMP echo with a payload (reachability only, no admin rights) | on |
| `relay` | tcp | Through a punchy relay server you run (opt-in, end-to-end encrypted) | off (external data path) |
| `turn-udp` | udp | Through a TURN server (RFC 8656), UDP to the server (opt-in) | off (external data path) |
| `turn-tcp` | udp | Through a TURN server, TCP to the server, UDP relay (opt-in) | off (external data path) |
| `tunnel` | signaling | Last resort: data over the live signaling channel you supplied (end-to-end encrypted) | off (opt-in) |

`udp-*` methods carry the reliable channel over punchy's own ARQ, plus native datagrams. The QUIC methods run on the same UDP sockets and count as paths of their own. `tcp-*` methods carry the reliable channel natively and send datagrams reliably (emulated). `top()` and `test_methods()` report which kind each path uses.

### Link-probe catalogue

`punchy.CATALOGUE` lists 52 link probes, 27 for peers on the same network and 25 for peers on different networks, and maps each to the punchy method that covers it. Probes that do the same thing in both sets map to one method. `punchy methods --catalogue` prints it, and `tests/test_units.py::test_every_catalogue_entry_is_implemented` fails if any probe has no implementation.

These methods go beyond the catalogue: `udp-prflx`, `udp-hairpin`, `tcp-hairpin`, `tcp-inbound`, `relay`, `turn-udp`, `turn-tcp` and `tunnel`.

Excluded: Bluetooth (BLE GATT, RFCOMM, L2CAP CoC, PAN). punchy is Wi-Fi and IP only.

## The data layer

| Call | What it does |
|---|---|
| `await link.send(data)` / `await link.recv()` | Reliable, ordered messages, up to `max_message` (64 MB). |
| `await link.open_stream()` / `await link.accept_stream()` | Reliable byte streams with their own flow control (`write`, `read`, `readexactly`, `close`, `async for`). |
| `await link.send_datagram(data)` / `await link.recv_datagram()` | Unreliable datagrams on the best UDP path (up to about 1160 bytes). |
| `async for msg in link`, `link.datagrams()` | Iterate over messages or datagrams. |
| `link.on_message(fn)`, `link.on_datagram(fn)` | Callbacks, plain or async (instead of `recv`). |
| `link.events()` | Async iterator of `path_change`, `disconnect`, `reconnect`, `retest` and `closed`. |
| `link.on_path_change`, `link.on_disconnect`, `link.on_reconnect` | Callbacks for the same events. |
| `await link.test_methods(methods=None)` | Speed test, then move to the fastest. Either side may call it, even both at once: the controlling side runs one test and both sides get the same rows, `top()` and active path. Each method is measured in both directions, one at a time, and ranked by the slower one (`up_mbps`, `down_mbps`; `throughput_mbps` is the smaller). With a peer on an older punchy it falls back to measuring the caller's sending direction. `on_progress=fn` calls `fn(punchy.SpeedProgress)` for each method: `start`, then `progress` (`direction` `up` then `down`, `bytes_done` of `bytes_total`, at most every 50 ms), then one `done` (`latency_ms`, `up_mbps`, `down_mbps`, `throughput_mbps`, or `error`). On the side that does not control the test the peer forwards its events (`remote=True`, at most every 200 ms; a peer on punchy 0.2.0 forwards none). |
| `link.top(n)` | The n fastest working methods now. |
| `link.is_connected`, `link.path`, `link.paths`, `link.report`, `link.stats` | State and the per-method report (status, connect time, latency, throughput, error). |
| `link.use_method(name)` | Pin reliable traffic to one method's path. |
| `link.sas` | Six digits both sides show. If they match, nobody is in the middle. |
| `punchy.Link(debug=True)` | Log the connect, speed tests, path switches and recovery through `logging` (see below). |

Reliable data is numbered at the link layer, above the paths. The receiver orders and de-duplicates by sequence number and acknowledges about every 256 KB or 20 ms.

When the active path dies, the sender re-sends whatever the peer has not acknowledged on the next path, so nothing is lost or repeated across a switch. Datagrams are not retransmitted, so a few may be lost during a switch.

### Step by step

Every step is public, so you can run one call or drive each stage yourself:

```python
link = punchy.Link(timeout=5)
agent = link.agent                              # the engine behind the Link
offer = await link.generate_offer()             # bind + gather_local_candidates + discover_nat + map_router_ports
agent.accept(punchy.parse_offer(their_string).data)   # keys and the session, no attempts yet
result = await agent.try_method("tcp-host")     # one method: status, connect ms, rtt, error
session = await agent.race(["udp-host", "tls"]) # a chosen set, first path wins
measured = await agent.speed_test_all(on_progress=print)   # [(path, SpeedResult)], SpeedProgress events as it runs
ranked = punchy.rank_paths(measured)
await agent.select_fastest(measured)            # move the link and tell the peer
session.use_path(ranked[0][0])                  # or migrate by hand
await session.close()
```

The standalone helpers `punchy.gather_local_candidates()`, `punchy.discover_nat()`, `punchy.map_router_ports()` and `punchy.predict_ports()` work without a link.

## Debug logging

Pass `debug=True` to `punchy.Link(...)`, `punchy.sync.Link(...)` or `punchy.connect(...)` to see what a connect does:

```python
link = punchy.Link(debug=True)
```

punchy logs through the standard `logging` module, under the `punchy` logger (`punchy.engine`, `punchy.session`, `punchy.link`). Each line starts with a short id of the link, so two links in one process are easy to tell apart. It covers candidate gathering, the NAT type and STUN answers, router port mappings, each method's start, result and connect time, the first path, every speed test (Mbit/s and latency), the ranking, path switches, failover, recovery and the periodic re-test with its 10% margin.

- `debug=True` sets the `punchy` logger to DEBUG. If neither it nor the root logger has a handler, it also prints to stderr with the time in milliseconds, logger name and level.
- `debug=logging.INFO` (any level) sets that level instead.
- `debug=some_logger` sends punchy's records to your `logging.Logger`.
- `debug=False` (the default) prints nothing. punchy only adds a `NullHandler`, so your own `logging` setup still decides what shows, for example `logging.getLogger("punchy").setLevel(logging.DEBUG)`.

Keys, secrets and whole offers are never logged. Candidate addresses are.

## Servers and defaults

punchy is peer-to-peer. Servers that only help two peers find each other are on by default, with backups. Servers that would carry your data are off unless you turn them on.

| Server kind | Purpose | Default | Control |
|---|---|---|---|
| Public STUN (Google, Cloudflare; tried in order as backups) | Setup: learn the public address and NAT type | On | `use_public_stun=False`, or `stun_servers=[...]` to replace the list |
| Your rendezvous or signaling server, or any channel you pass to `connect()` | Setup: swap offers | Used when you pass one | `RendezvousSignaling`, `CallbackSignaling`, `setup_servers=[...]` |
| Public rendezvous servers | Setup | None ship (`SETUP_SERVERS` is empty) | `use_setup_servers` |
| Your router (UPnP-IGD, NAT-PMP, PCP) | Setup: port mappings and IPv6 pinholes | On | `port_mapping=False` |
| punchy relay (`punchy relay`, self-hosted) | Data path | Off | `relays=["punchy://host:7601"]` enables just that relay |
| TURN servers (yours) | Data path | Off | `relays=["turn://user:pass@host:3478?transport=udp"]` |
| Public relays | Data path | Off, and the list is empty | `use_public_relays=True` plus `allow_external_data_paths=True` |
| Teredo relays (on `udp-teredo`, `tcp-teredo` paths) | Data path, run by third parties | Off | `allow_external_data_paths=True` |
| Overlay network relays (Tailscale, ZeroTier, on `*-overlay` paths) | Data path, run by the overlay | Off | `allow_external_data_paths=True` |
| Your signaling channel as a data path (`tunnel`) | Data path, last resort | Off | `tunnel=True` (signaling mode only) |

With `allow_external_data_paths=False` (the default), those methods are skipped and reported as `disabled: external data path`. Listing relays in `relays=[...]` is an explicit choice and enables just those relays.

Enabled relays race, get speed tested and fail over like any other path. The background re-test keeps checking for a direct path and moves to it when one works. `top()` marks any path whose traffic may cross a third party's server, and data through any relay stays end-to-end encrypted.

No anonymous public relay was found that is reliable enough to ship as a default, so `PUBLIC_RELAYS` is empty. Free public TURN offers either require an account or come with no uptime promise.

## Signaling helpers

You do not need any of these with offers: copy-paste, a chat message, a file or a QR code works. They help when you already have a channel, or want one without a server:

| Helper | Channel |
|---|---|
| `RendezvousSignaling("host:7600", room)` | A `punchy rendezvous` server (forwards a connect's few messages, never data) |
| `CallbackSignaling(send_text, recv_text)` | Any text channel you have (WebSocket, MQTT, a chat bot) |
| `LanSignaling(room)` | UDP multicast and broadcast on the LAN, no server |
| `SweepSignaling(room)` | TCP sweep of the local /24 when multicast is filtered |
| `ManualSignaling(show, read)` | One token each way, by hand |
| `MemorySignaling.pair()` | In-process (tests) |
| `offer.to_qr()`, `punchy.extras.acoustic` | QR codes and sound, for bootstrap |

With a live channel, use `link = await punchy.connect(signaling, **options)`. Candidates then trickle over the channel as they arrive.

## Command line

```bash
punchy doctor                 # interfaces, NAT type, router support (NAT-PMP, PCP, UPnP), likely methods
punchy doctor --no-public-stun --json
punchy methods --catalogue    # every method, and the link-probe catalogue
punchy chat                   # swap offers, watch the speed tests live, print the top 5 and the pick, then chat
punchy rendezvous --port 7600 # signaling server (plus a STUN responder on the same UDP port)
punchy relay --port 7601      # self-hosted relay for peers that opt in with relays=[...]
punchy bench                  # loopback benchmark
```

## Platforms and networks

| Capability | Windows | macOS | Linux | Android (Python) | iOS (Python apps) |
|---|---|---|---|---|---|
| UDP/TCP direct, IPv4 and IPv6 | Yes | Yes | Yes | Yes | Yes |
| IPv6 link-local | Yes | Yes | Yes | Yes | Yes |
| Broadcast and multicast discovery | Yes (firewall prompt) | Yes | Yes | Often filtered | Needs Apple's multicast entitlement |
| mDNS name and Bonjour | Yes | Yes | Yes (Avahi for `.local` names) | Partial | Bonjour yes, raw multicast no |
| LLMNR, NetBIOS | Answered by Windows | Rarely answered | Rarely answered | No | No |
| UPnP, NAT-PMP, PCP requests | Yes | Yes | Yes | Yes | Yes |
| TCP Fast Open | Yes | Plain TCP fallback | Yes | Yes | Plain TCP fallback |
| TCP simultaneous open | Yes | Yes | Yes | Yes | Yes |
| ICMP echo without admin | Yes (IcmpSendEcho) | Yes | If `ping_group_range` allows | Usually | No |
| QUIC, WebRTC | Yes | Yes | Yes | If the wheels build | No |

| Network situation | What usually works |
|---|---|
| Same LAN, or both on one hotspot | Every same-network method. `udp-host` and `tcp-host` connect in a few milliseconds. |
| Guest network with client isolation | Nothing on the LAN. Cross-network methods if both reach the Internet. |
| Both have global IPv6 | `udp-ipv6` and `tcp-ipv6`: stateful firewalls open on the simultaneous send. |
| One side behind a cone NAT | `udp-srflx` (hole punch); `tcp-simopen` on many NATs |
| Router with UPnP, NAT-PMP or PCP | `*-upnp`, `*-natpmp`, `*-pcp`, which work even with a symmetric NAT |
| One symmetric NAT, one cone NAT | `udp-predict` (sequential NATs), `udp-birthday` (random NATs, a few seconds) |
| Two symmetric NATs, or UDP blocked | Usually no direct path. Opt in to a relay or TURN, or to `tunnel`. |
| Behind a TLS-only or HTTP-only middlebox | `tls`, `https`, `wss`, `http`, `ws` |

## Benchmarks

`python benchmarks/bench.py` (or `punchy bench`) runs both peers in one process on 127.0.0.1 (`::1` for the IPv6 methods), so the numbers measure punchy's own overhead (Python, crypto, the ARQ), not a network. Measured on Windows 11, Intel Core i7-12650H, Python 3.11, Proactor event loop.

The full run below happened while other apps kept the CPU at about 60% load, so treat it as a floor. Numbers on this laptop swung 10x or more with load.

Connect time per method (race start to the first verified path, offers already built, that method alone):

| Method | Connect | Method | Connect |
|---|---|---|---|
| `tcp-host` | 58 ms | `udp-host` | 95 ms |
| `ws` | 100 ms | `bcast` | 136 ms |
| `tfo` | 149 ms | `http` | 260 ms |
| `mcast4` | 290 ms | `relay` (local relay server) | 301 ms |
| `udp-ipv6` | 304 ms | `tcp-ipv6` | 307 ms |
| `ssdp` | 315 ms | `dbcast` | 342 ms |
| `https` | 405 ms | `wss` | 483 ms |
| `tls` | 587 ms | `wsd` | 635 ms |
| `quic` (after `udp-host`) | 820 ms | `webrtc` (after `udp-host`) | 1278 ms |
| `mdnsname` | 1591 ms | `bonjour` | 7383 ms |

`llmnr` and `netbios` did not connect here: Windows does not answer its own name queries.

Throughput (one stream, median of 3 runs) and other figures from the same busy run:

| Measurement | Result |
|---|---|
| `tcp-host`, ChaCha20-Poly1305 | 21 Mbit/s (runs: 19, 21, 25) |
| `tcp-host`, AES-256-GCM | 47 Mbit/s (45, 47, 77) |
| `udp-host`, NewReno ARQ | 29 Mbit/s (25, 29, 43) |
| `udp-host`, fixed window | 74 Mbit/s (50, 74, 78) |
| `udp-host`, CUBIC | 59 Mbit/s (43, 59, 59) |
| `tls` | 72 Mbit/s |
| `ws` | 35 Mbit/s |
| `quic` (aioquic) | 7 Mbit/s |
| 64-byte message round trip, `tcp-host` | 319 us median |
| 64-byte message round trip, `udp-host` | 1286 us median |
| 100-byte messages, one direction | 8,193/s (`tcp-host`), 7,545/s (`udp-host`) |

Spot measurements on the same laptop with less load, taken during development:

| Measurement | Result |
|---|---|
| Connect, `udp-host` alone | 3 to 5 ms (path verified after 1.7 to 2.1 ms) |
| Connect, `tcp-host` alone | 5 to 6 ms |
| Connect, every method racing (10+ virtual adapters on this machine) | first path after 45 to 72 ms |
| Speed test (2 MB per method), TCP-based methods | 950 to 1,520 Mbit/s |
| Stream, `tcp-host` | 776 to 1,990 Mbit/s |
| Stream, `udp-host` (60 KB datagrams after the loopback size probe) | 185 to 196 Mbit/s |
| Stream, `quic` (aioquic) | up to 170 Mbit/s |
| 100-byte messages, one direction | 179,000/s (`tcp-host`), 158,000/s (`udp-host`) |
| Failover test: 24 MB with the active path killed at 8 MB | SHA-256 matches, finishes in under 2 s |

On loopback the fastest path was a TCP path in every run, and the speed test picked it.

## Limitations

- Cross-network methods need the peer's public address. With `use_public_stun=False` and no router help, it is learned only after some first path works (LAN, IPv6, or a mapping). Two peers on different NATs with nothing else in common cannot punch without STUN.
- Two symmetric NATs rarely meet without a relay. Birthday probing helps when only one side is symmetric.
- punchy's UDP reliability layer runs in Python. TCP paths are much faster on the same network, and the speed test picks them when they are.
- Datagrams are dropped during a path switch, and are not retransmitted.
- On Windows, the first broadcast, multicast or listening socket may trigger a firewall prompt. Without permission, inbound methods fail and outbound ones still work.
- `aiortc` (WebRTC) is slow and CPU-bound; it is there for its independent ICE, not for speed.
- The TURN client was tested against a minimal TURN server in the test suite, not against coturn or a hosted TURN service.

## Getting help and contributing

Questions and bug reports go to [Github issues](https://github.com/EpicCodeWizard/punchy/issues). Pull requests are welcome; [CONTRIBUTING.md](CONTRIBUTING.md) lists the checks to run and the requirements for changes, including tests for new functionality. Security problems: see [SECURITY.md](SECURITY.md).

## Development

```bash
python -m venv .venv && . .venv/bin/activate   # .venv\Scripts\activate on Windows
pip install -e ".[dev,qr]"
python -m pytest -q -rs   # loopback end-to-end tests; skips explain what this machine lacks
ruff check src tests && mypy
python benchmarks/bench.py --quick
```

Releases: bump `src/punchy/_version.py`, add the version's section to [CHANGELOG.md](CHANGELOG.md), commit, then push a matching tag such as `v0.3.2`. The release workflow fails if the tag and `_version.py` differ. It builds the wheel and sdist, attests their build provenance, waits for approval in the `pypi` environment, publishes to PyPI with trusted publishing (no API token) and PEP 740 attestations, and then creates the Github Release with the changelog notes, both files and the Sigstore bundle.

## Verifying releases

Every release is built from its tag by [release.yml](.github/workflows/release.yml) on Github Actions and signed with Sigstore. To check that a file came from this repository:

```bash
# PyPI's PEP 740 attestations (pip install pypi-attestations)
pypi-attestations verify pypi --repository https://github.com/EpicCodeWizard/punchy pypi:punchy-0.3.2-py3-none-any.whl

# Github build provenance for a downloaded wheel or sdist
gh attestation verify punchy-0.3.2-py3-none-any.whl --repo EpicCodeWizard/punchy

# the Github Release itself (immutable releases)
gh release verify v0.3.2 --repo EpicCodeWizard/punchy
gh release verify-asset v0.3.2 punchy-0.3.2-py3-none-any.whl --repo EpicCodeWizard/punchy
```

Each Github Release also has the Sigstore bundle as `punchy-X.Y.Z.intoto.jsonl`. Security issues: see [SECURITY.md](SECURITY.md).

## Security

- Each connect makes a fresh X25519 key pair. HKDF-SHA256 derives a key per direction per path. Every UDP packet and TCP record is sealed with ChaCha20-Poly1305 (or AES-256-GCM, via `cipher="aesgcm"`), with a 2048-packet replay window.
- `psk=` mixes a shared secret into the key exchange. A wrong key never connects.
- `identity=punchy.Identity.load_or_create(path)` signs the offer with Ed25519. `expect_peer=<hex>` rejects any other peer.
- Without either, whoever carries the offers could swap them. Compare `link.sas` out of band, or use `psk` or identities.
- TLS, HTTPS and WSS wrappers pin the peer's certificate fingerprint from its offer. QUIC pins the server certificate and proves the link keys with an HMAC.

## License

MIT, see [LICENSE](LICENSE).
