"""The ``punchy`` command: diagnostics, a two-terminal chat, the rendezvous and relay helpers,
and the benchmark."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import logging
import os
import socket
import sys
from typing import TYPE_CHECKING, Any, TextIO

from . import __version__, netinfo, portmap, stun
from .config import DEFAULT_STUN
from .errors import PunchyError
from .methods import METHODS

if TYPE_CHECKING:
    from .link import Link, MethodSpeed
    from .session import SpeedProgress


def _p(*a: Any) -> None:
    print(*a, flush=True)


async def doctor(args: argparse.Namespace) -> int:
    """Print interfaces, the NAT type and what the router offers, then which methods apply."""
    out: dict[str, Any] = {"version": __version__}
    addrs = netinfo.local_addresses()
    out["interfaces"] = [{"ip": a.ip, "type": a.type, "interface": a.interface} for a in addrs]
    servers = args.stun or ([] if args.no_public_stun else list(DEFAULT_STUN))
    sock = await _udp_endpoint()
    try:
        resolved = await stun.resolve_servers(servers)
        results = []
        for s in resolved:
            m = await sock.stun_query(s)
            if m is not None:
                results.append((s, m))
        nat = stun.classify(sock.local_port, {a.ip for a in addrs}, results)
    finally:
        sock.close()
    out["nat"] = {
        "type": nat.type,
        "public": list(nat.mapped) if nat.mapped else None,
        "delta": nat.delta,
        "preserves_port": nat.preserves_port,
        "detail": nat.detail,
    }
    gw = netinfo.default_gateway()
    out["gateway"] = gw
    router: dict[str, Any] = {}
    if not args.no_router:
        local = netinfo.primary_ipv4()
        guesses = netinfo.gateway_guesses()
        pmp = None
        pcp = False
        for g in guesses[:2]:
            pmp = pmp or await portmap.natpmp_external(g)
            if local and not pcp:
                pcp = await portmap.pcp_announce(g, local)
        router["natpmp"] = pmp or False
        router["pcp"] = pcp
        locs = await portmap.upnp_discover(local or "0.0.0.0", 1.5)
        upnp_ext = None
        for loc in locs:
            svc = await portmap.upnp_service(loc)
            if svc:
                upnp_ext = await portmap.upnp_external_ip(*svc)
                break
        router["upnp"] = upnp_ext or (bool(locs) and "IGD found, no WAN service") or False
        router["gateway6"] = portmap.default_gateway6()
    out["router"] = router
    v6 = any(a.type == "ipv6" for a in addrs)
    ll6 = any(a.type == "ll" and ":" in a.ip for a in addrs)
    expect = {
        "same network": "udp-host, tcp-host, tls, http(s), ws(s), tfo, discovery (mDNS, SSDP, WSD, LLMNR, NetBIOS)",
        "ipv6": "udp-ipv6, tcp-ipv6 (global IPv6 present)" if v6 else "no global IPv6 here",
        "link-local ipv6": "udp-ll, tcp-ll" if ll6 else "no IPv6 link-local here",
        "hole punching": {
            "open": "no NAT: direct inbound works",
            "cone": "udp-srflx very likely, tcp-simopen possible",
            "symmetric": "udp-predict and udp-birthday needed; works when the peer has a cone NAT",
            "unknown": "unclear (STUN gave one answer, or STUN is off)",
            "blocked": "UDP to the Internet looks blocked: TCP methods, mappings or a relay only",
        }.get(nat.type, "?"),
        "router mappings": ", ".join(k for k, v in router.items() if v and k != "gateway6") or "none answered",
    }
    out["expect"] = expect
    if args.json:
        _p(json.dumps(out, indent=2))
        return 0
    _p(f"punchy {__version__} doctor")
    _p("\ninterfaces:")
    for a in out["interfaces"]:
        _p(f"  {a['ip']:<40} {a['type']:<9} {a['interface']}")
    _p(f"\nNAT: {nat.type}  public {':'.join(map(str, nat.mapped)) if nat.mapped else '?'}  ({nat.detail})")
    _p(f"gateway: {gw or '?'}")
    if router:
        _p(
            f"router: NAT-PMP {router['natpmp'] or 'no'}, PCP {'yes' if router['pcp'] else 'no'}, "
            f"UPnP-IGD {router['upnp'] or 'no'}, IPv6 gateway {router['gateway6'] or '?'}"
        )
    _p("\nwhat to expect:")
    for k, v in expect.items():
        _p(f"  {k:<16} {v}")
    _p(f"\n{len(METHODS)} methods available; see `punchy methods`.")
    return 0


async def _udp_endpoint() -> Any:
    from .udp import UdpEndpoint

    return await UdpEndpoint.bind(socket.AF_INET, 0)


def methods(args: argparse.Namespace) -> int:
    from .methods import CATALOGUE

    for m in METHODS:
        _p(f"{m.name:<14} {m.transport:<9} {m.description}{'  [extra: ' + m.extra + ']' if m.extra else ''}")
    if args.catalogue:
        _p("\nlink-probe catalogue -> punchy method:")
        for k, v in CATALOGUE.items():
            _p(f"  {k:<18} {v}")
    return 0


def _ms(v: float | None) -> str:
    return f"{v:.2f} ms" if v is not None else "?"


def _mbit(v: float | None) -> str:
    return f"{v:.1f} Mbit/s" if v is not None else "?"


def _result_text(lat: float | None, up: float | None, down: float | None) -> str:
    text = f"{_ms(lat):>10}  up {_mbit(up):>13}"
    return text + (f"  down {_mbit(down):>13}" if down is not None else "")


def _compact(lat: float | None, up: float | None, down: float | None) -> str:
    # fits one 80-column line next to the name and the bar
    num = "{:.1f}".format
    text = f"{_ms(lat)}  up {num(up) if up is not None else '?'}"
    return text + (f"  down {num(down)}" if down is not None else "") + " Mbit/s"


class _Row:
    __slots__ = ("current", "finished", "remote", "task", "total")

    def __init__(self, task: Any, total: int, remote: bool = False) -> None:
        self.task = task
        self.total = total
        self.remote = remote
        self.current = ""
        self.finished: set[str] = set()


class SpeedDisplay:
    """Shows each method's speed test while it runs: a line per method, added as its test
    starts. On a terminal each line has a bar and live numbers, and the lines above are
    redrawn in place (rich moves the cursor back up); finished lines stay as plain output.
    Anywhere else (a pipe, a file, tests) it prints one line when a test starts and one
    when it ends, with no cursor codes. Pass it as ``on_progress`` to
    :meth:`punchy.Link.test_methods`, inside ``with display:``."""

    def __init__(self, stream: TextIO | None = None, live: bool | None = None) -> None:
        self.stream = stream if stream is not None else sys.stdout
        isatty = getattr(self.stream, "isatty", None)
        self.live = live if live is not None else bool(isatty and isatty())
        self.rows: dict[str, _Row] = {}
        self._progress: Any = None

    def _line(self, text: str) -> None:
        print(text, file=self.stream, flush=True)

    def __enter__(self) -> SpeedDisplay:
        self._line("speed testing every working method...")
        if self.live:
            # rich is only needed here, so `import punchy` and the other commands never load it
            from rich.console import Console
            from rich.progress import BarColumn, Progress, TextColumn

            self._progress = Progress(
                TextColumn("  {task.fields[method]:<14}"),
                BarColumn(bar_width=20),
                TextColumn("{task.fields[info]}"),
                console=Console(file=self.stream, force_terminal=True),
                refresh_per_second=12,
            )
            self._progress.start()
        return self

    def __exit__(self, *exc: object) -> None:
        if self._progress is not None:
            self._progress.stop()
            self._progress = None

    def __call__(self, ev: SpeedProgress) -> None:
        row = self.rows.get(ev.method)
        if row is None:
            self._start(ev)
            row = self.rows[ev.method]
        if row.current == "done":
            return
        if ev.kind == "progress":
            if row.current and ev.direction != row.current:
                row.finished.add(row.current)
            row.current = ev.direction
            mib = f"{ev.bytes_done / 1048576:.1f}/{ev.bytes_total / 1048576:.1f} MiB"
            info = (
                f"{ev.direction:<4} {mib:>13}  {_ms(ev.latency_ms):>10}{'  [dim]by peer[/dim]' if row.remote else ''}"
            )
            self._update(row, len(row.finished) * row.total + ev.bytes_done, info)
        elif ev.kind == "done":
            self._done(ev.method, ev.latency_ms, ev.up_mbps, ev.down_mbps, ev.throughput_mbps, ev.error)

    def _start(self, ev: SpeedProgress) -> None:
        total = max(1, ev.bytes_total)
        peer = " (measured by the peer)" if ev.remote else ""
        task = None
        if self._progress is not None:
            task = self._progress.add_task("", total=2 * total, method=ev.method, info=f"[dim]starting{peer}[/dim]")
        else:
            self._line(f"  {ev.method:<14} started{peer}")
        self.rows[ev.method] = _Row(task, total, ev.remote)

    def _update(self, row: _Row, completed: int, info: str) -> None:
        if self._progress is not None:
            self._progress.update(row.task, completed=completed, info=info)

    def _done(
        self,
        method: str,
        lat: float | None,
        up: float | None,
        down: float | None,
        tp: float | None,
        error: str,
    ) -> None:
        row = self.rows[method]
        if row.current == "done":
            return
        row.current = "done"
        text = _result_text(lat, up, down) if tp is not None else f"failed: {error or 'not measured'}"
        if self._progress is not None:
            from rich.markup import escape

            shown = f"[green]{_compact(lat, up, down)}[/green]" if tp is not None else f"[red]{escape(text)}[/red]"
            done = 2 * row.total if tp is not None else len(row.finished) * row.total
            self._progress.update(row.task, completed=done, info=shown)
        else:
            self._line(f"  {method:<14} {'done  ' if tp is not None else ''}{text}")

    def finish(self, rows: list[MethodSpeed]) -> None:
        """Fill in methods whose test was never shown (a peer that forwards no progress)."""
        for r in rows:
            if r.method in self.rows and self.rows[r.method].current == "done":
                continue
            if r.method not in self.rows:
                self.rows[r.method] = _Row(None, 1)
                if self._progress is not None:
                    self.rows[r.method].task = self._progress.add_task("", total=2, method=r.method, info="")
            self._done(r.method, r.latency_ms, r.up_mbps, r.down_mbps, r.throughput_mbps, r.error)


async def speed_report(link: Link, stream: TextIO | None = None) -> list[str]:
    """Run the shared speed test (both peers get the same result), showing each method's
    test live (:class:`SpeedDisplay`), and return the lines ``punchy chat`` prints next:
    the top 5 methods, then the one the link picked."""
    try:
        with SpeedDisplay(stream) as display:
            rows = await link.test_methods(on_progress=display)
            display.finish(rows)
    except PunchyError as e:
        return [f"speed test failed: {e}", f"using {link.path}"]
    lines = ["\ntop 5 methods:", f"  {'#':<3}{'method':<14} {'latency':>10} {'throughput':>14}  transport"]
    for i, r in enumerate(link.top(5), 1):
        lat = f"{r.latency_ms:.2f} ms" if r.latency_ms is not None else "?"
        tp = f"{r.throughput_mbps:.1f} Mbit/s" if r.throughput_mbps is not None else "not measured"
        lines.append(f"  {i:<3}{r.method:<14} {lat:>10} {tp:>14}  {r.transport}/{r.reliable}")
    p = link.path
    lines.append(f"\npicked {p.method} ({p.transport} {p.local} -> {p.remote})" if p else "\nno path picked")
    return lines


def read_long_line(stream: TextIO | None = None) -> str:
    """Read one line from the terminal with no length limit.

    A POSIX terminal in its normal (canonical) mode keeps at most MAX_CANON bytes of an unfinished
    line: 1024 on macOS, 4096 on Linux. Past that it beeps and drops the rest, so a pasted offer
    longer than that never arrives whole. Here the terminal is switched to non-canonical mode for
    the one line, and echo and backspace are done by hand. Pipes and Windows read normally.
    """
    stream = stream or sys.stdin
    if sys.platform == "win32" or not stream.isatty():
        return stream.readline()
    import termios

    fd = stream.fileno()
    old = termios.tcgetattr(fd)
    new = termios.tcgetattr(fd)
    new[3] &= ~(termios.ICANON | termios.ECHO)
    new[6][termios.VMIN] = 1
    new[6][termios.VTIME] = 0
    out = sys.stdout
    buf = bytearray()
    try:
        termios.tcsetattr(fd, termios.TCSADRAIN, new)
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            for c in chunk:
                if c in (10, 13):  # Enter
                    out.write("\n")
                    out.flush()
                    return buf.decode(errors="replace") + "\n"
                if c in (8, 127):  # backspace
                    if buf:
                        buf.pop()
                        out.write("\b \b")
                elif c == 4:  # Ctrl-D
                    if not buf:
                        return ""
                elif c == 21:  # Ctrl-U clears the line
                    out.write("\b \b" * len(buf))
                    buf.clear()
                elif c >= 32 or c == 9:
                    buf.append(c)
                    if c < 128:
                        out.write(chr(c))
            out.flush()
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)
    return buf.decode(errors="replace")


async def chat(args: argparse.Namespace) -> int:
    """Swap offers by copy-paste, connect, then pipe stdin lines to the peer."""
    from .link import Link

    kw: dict[str, Any] = {"use_public_stun": not args.no_public_stun}
    if args.psk:
        kw["psk"] = args.psk
    link = Link(**kw)
    offer = await link.generate_offer()
    _p("\nyour offer (give it to the other side):\n")
    _p(offer.to_string())
    _p("\npaste the other side's offer and press Enter:")
    loop = asyncio.get_running_loop()
    remote = "".join((await loop.run_in_executor(None, read_long_line)).split())
    await link.connect(remote)
    _p(f"\nconnected; codes {link.sas} (compare with the peer)")
    for line in await speed_report(link):
        _p(line)
    if sys.stdin.isatty() and sys.stdout.isatty():
        from . import chatui

        _p("\nchat started; type /top to test again, Ctrl-C to leave")
        try:
            return await chatui.run(link, speed_report)
        finally:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(link.close(), 2)
    _p("\nchat started; type /top to test again")

    async def reader() -> None:
        async for msg in link:
            _p(f"peer> {msg.decode(errors='replace')}")

    task = asyncio.create_task(reader())
    try:
        while True:
            line = await loop.run_in_executor(None, sys.stdin.readline)
            if not line:
                break
            if line.strip() == "/top":
                for out in await speed_report(link):
                    _p(out)
                continue
            await link.send(line.rstrip("\n").encode())
    finally:
        task.cancel()
        await link.close()
    return 0


async def rendezvous(args: argparse.Namespace) -> int:
    from .server import RendezvousServer

    srv = RendezvousServer(args.host, args.port, stun_server=not args.no_stun)
    await srv.start()
    _p(f"punchy rendezvous (signaling only) on {args.host}:{srv.port}; STUN {'off' if args.no_stun else 'on'}")
    await srv.serve_forever()
    return 0


async def relay(args: argparse.Namespace) -> int:
    from .server import RelayServer

    srv = RelayServer(args.host, args.port)
    await srv.start()
    _p(f"punchy relay on {args.host}:{srv.port}; peers opt in with relays=['punchy://<this host>:{srv.port}']")
    await srv.serve_forever()
    return 0


async def bench(args: argparse.Namespace) -> int:
    from .bench import run

    await run(args)
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="punchy", description="Peer-to-peer links between any two Python programs.")
    ap.add_argument("--version", action="version", version=f"punchy {__version__}")
    ap.add_argument("-v", "--verbose", action="store_true")
    sub = ap.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("doctor", help="show interfaces, NAT type, router support and likely methods")
    d.add_argument("--stun", action="append", help="your own STUN server host:port (repeatable)")
    d.add_argument("--no-public-stun", action="store_true", help="do not ask public STUN servers")
    d.add_argument("--no-router", action="store_true", help="skip NAT-PMP, PCP and UPnP checks")
    d.add_argument("--json", action="store_true")

    m = sub.add_parser("methods", help="list every connection method")
    m.add_argument("--catalogue", action="store_true", help="also print the link-probe catalogue")

    c = sub.add_parser(
        "chat", help="swap offers by copy-paste, show the top 5 methods and the pick, then chat (/top tests again)"
    )
    c.add_argument("--psk", help="pre-shared key both sides type")
    c.add_argument("--no-public-stun", action="store_true")

    r = sub.add_parser("rendezvous", help="run a rendezvous server (signaling only, never data)")
    r.add_argument("--host", default="0.0.0.0")
    r.add_argument("--port", type=int, default=7600)
    r.add_argument("--no-stun", action="store_true", help="do not answer STUN on the same UDP port")

    rl = sub.add_parser("relay", help="run a relay server (an opt-in data path for your own peers)")
    rl.add_argument("--host", default="0.0.0.0")
    rl.add_argument("--port", type=int, default=7601)

    b = sub.add_parser("bench", help="loopback benchmark: connect time, latency, throughput per method")
    b.add_argument("--bytes", type=int, default=32 << 20, help="bytes per throughput test")
    b.add_argument("--quick", action="store_true", help="smaller transfers")
    b.add_argument("--json", action="store_true")
    b.add_argument("--repeat", type=int, default=3, help="runs per throughput test (the median is shown)")

    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.WARNING, format="%(message)s")
    if args.cmd == "methods":
        return methods(args)
    fn = {"doctor": doctor, "chat": chat, "rendezvous": rendezvous, "relay": relay, "bench": bench}[args.cmd]
    try:
        return asyncio.run(fn(args))
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
