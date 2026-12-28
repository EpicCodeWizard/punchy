"""Pure unit tests: codecs, crypto, configuration, the catalogue mapping."""

from __future__ import annotations

import socket

import pytest

import punchy
from punchy import crypto, discovery, portmap, stun, wrappers
from punchy import engine as connect_mod
from punchy.candidates import Candidate
from punchy.config import Config
from punchy.link import Offer
from punchy.methods import CATALOGUE, EXCLUDED, METHOD_NAMES, method_info
from punchy.session import SpeedResult, rank_paths

# the link-probe catalogue, probe for probe
CATALOGUE_SAME = [
    "tcp",
    "tcp6ll",
    "tcp6",
    "tfo",
    "udp",
    "udp6ll",
    "udp6",
    "bcast",
    "dbcast",
    "mcast4",
    "mcast6",
    "bonjour",
    "mdnsname",
    "llmnr",
    "netbios",
    "ssdp",
    "wsd",
    "tls",
    "http",
    "https",
    "ws",
    "wss",
    "quic",
    "quicdg",
    "webrtc",
    "webrtcu",
    "icmp",
]
CATALOGUE_DIFF = [
    "udp-host",
    "udp-public",
    "udp-overlay",
    "udp-ipv6",
    "udp-teredo",
    "udp-srflx",
    "udp-upnp",
    "udp-natpmp",
    "udp-pcp",
    "udp-predict",
    "udp-birthday",
    "tcp-host",
    "tcp-public",
    "tcp-overlay",
    "tcp-ipv6",
    "tcp-teredo",
    "tcp-pp",
    "tcp-upnp",
    "tcp-natpmp",
    "tcp-pcp",
    "tcp-simopen",
    "tcp-lowttl",
    "quic-punch",
    "webrtc",
    "webrtcu",
]


def _resolve(dotted: str) -> object:
    import importlib

    if dotted.startswith("Agent."):
        return getattr(connect_mod.Agent, dotted.split(".", 1)[1])
    mod, cls, fn = dotted.rsplit(".", 2)
    return getattr(getattr(importlib.import_module(mod), cls), fn)


def test_every_catalogue_entry_is_implemented() -> None:
    ids = [f"same:{x}" for x in CATALOGUE_SAME] + [f"diff:{x}" for x in CATALOGUE_DIFF]
    assert len(ids) == 52
    missing = [i for i in ids if i not in CATALOGUE]
    assert not missing, f"catalogue entries with no punchy method: {missing}"
    for cid in ids:
        name = CATALOGUE[cid]
        assert name in METHOD_NAMES, cid
        assert name in connect_mod.IMPLEMENTATION, f"{name} has no implementing function"


@pytest.mark.parametrize("name", list(connect_mod.IMPLEMENTATION))
def test_implementation_functions_exist(name: str) -> None:
    assert callable(_resolve(connect_mod.IMPLEMENTATION[name]))
    assert method_info(name) is not None


def test_every_method_has_an_implementation() -> None:
    assert set(METHOD_NAMES) == set(connect_mod.IMPLEMENTATION)


def test_method_count() -> None:
    assert len(METHOD_NAMES) == 54


def test_quic_webrtc_and_bonjour_are_on_by_default() -> None:
    cfg = Config()
    assert cfg.quic and cfg.webrtc and cfg.discovery
    for m in ("quic", "quicdg", "quic-punch", "webrtc", "webrtcu", "bonjour"):
        assert cfg.allows(m), m
        assert method_info(m).extra == "", m
    off = Config(quic=False, webrtc=False)
    assert not off.quic and not off.webrtc


def test_only_bluetooth_is_excluded() -> None:
    assert len(EXCLUDED) == 1 and "bluetooth" in next(iter(EXCLUDED))


def test_key_schedule_agrees_and_roles_differ() -> None:
    a, b = crypto.Ephemeral(), crypto.Ephemeral()
    ka, kb = crypto.KeySchedule(a, b.public, "psk"), crypto.KeySchedule(b, a.public, "psk")
    assert ka.master == kb.master and ka.sas == kb.sas
    assert ka.controlling != kb.controlling
    cid = crypto.new_cid()
    ct = ka.send_aead(cid).encrypt(crypto.nonce(7), b"hello", b"hdr")
    assert kb.recv_aead(cid).decrypt(crypto.nonce(7), ct, b"hdr") == b"hello"
    wrong = crypto.KeySchedule(b, a.public, "other")
    assert wrong.master != ka.master


def test_identity_signs_and_verifies(tmp_path) -> None:  # type: ignore[no-untyped-def]
    ident = crypto.Identity.load_or_create(tmp_path / "id")
    again = crypto.Identity.load_or_create(tmp_path / "id")
    assert ident.public_key == again.public_key
    sig = ident.sign(b"x")
    assert crypto.verify(ident.public_key, sig, b"x")
    assert not crypto.verify(ident.public_key, sig, b"y")


@pytest.mark.parametrize("addr", [("203.0.113.5", 40000), ("2001:db8::1", 5000)])
def test_stun_round_trip(addr: tuple[str, int]) -> None:
    txid, req = stun.request()
    assert stun.parse_request(req) == txid
    resp = stun.response(txid, addr)
    assert stun.parse_response(resp) == (txid, addr)


def test_nat_classification() -> None:
    s1, s2 = ("1.1.1.1", 3478), ("2.2.2.2", 3478)
    assert stun.classify(5000, set(), []).type == "blocked"
    assert stun.classify(5000, set(), [(s1, ("9.9.9.9", 5000))]).type == "unknown"
    cone = stun.classify(5000, set(), [(s1, ("9.9.9.9", 6000)), (s2, ("9.9.9.9", 6000))])
    assert cone.type == "cone" and not cone.preserves_port
    sym = stun.classify(5000, set(), [(s1, ("9.9.9.9", 6000)), (s2, ("9.9.9.9", 6002))])
    assert sym.type == "symmetric" and sym.delta == 2
    assert stun.classify(5000, {"9.9.9.9"}, [(s1, ("9.9.9.9", 5000))]).type == "open"


def test_port_prediction() -> None:
    nat = stun.NatInfo(type="symmetric", mapped=("9.9.9.9", 6000), mapped_b=("9.9.9.9", 6002), delta=2)
    assert connect_mod.predict_ports(nat, 3) == [("9.9.9.9", 6004), ("9.9.9.9", 6006), ("9.9.9.9", 6008)]
    assert connect_mod.predict_ports(stun.NatInfo(type="cone"), 3) == []


def test_router_request_layouts() -> None:
    assert len(portmap.natpmp_map_request("udp", 4000, 4000, 3600)) == 12
    req = portmap.pcp_map_request("udp", 4000, "192.168.1.20", b"\x01" * 12)
    assert len(req) == 60 and req[:2] == b"\x02\x01" and req[18:24] == b"\xff\xff\xc0\xa8\x01\x14"
    req6 = portmap.pcp_map_request("tcp", 4000, "2001:db8::5", b"\x01" * 12)
    assert len(req6) == 60 and req6[36] == 6 and req6[8:24] == socket.inet_pton(socket.AF_INET6, "2001:db8::5")


def test_name_query_codecs() -> None:
    tid, q = discovery.llmnr_query("myhost")
    answer = (
        q[:2]
        + b"\x80\x00\x00\x01\x00\x01\x00\x00\x00\x00"
        + q[12:]
        + b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x1e\x00\x04"
        + socket.inet_aton("10.0.0.7")
    )
    assert discovery.parse_dns_answers(answer, tid) == ["10.0.0.7"]
    tid2, nq = discovery.nbns_query("MYHOST")
    assert len(discovery.nbns_encode("MYHOST")) == 34
    reply = (
        nq[:2]
        + b"\x85\x00\x00\x00\x00\x01\x00\x00\x00\x00"
        + discovery.nbns_encode("MYHOST")
        + b"\x00\x20\x00\x01\x00\x00\x00\x00\x00\x06\x00\x00"
        + socket.inet_aton("10.0.0.9")
    )
    assert discovery.parse_nbns(reply, tid2) == ["10.0.0.9"]


def test_websocket_mask_round_trip() -> None:
    key = b"\x01\x02\x03\x04"
    data = bytes(range(200))
    assert wrappers._mask(wrappers._mask(data, key), key) == data
    assert wrappers.ws_accept("dGhlIHNhbXBsZSBub25jZQ==") == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="


def test_candidate_wire() -> None:
    c = Candidate("udp", "192.168.1.2", 4000, "host")
    assert Candidate.from_wire(c.to_wire()) == c
    assert Candidate.from_wire(["udp", "x", 0, "host"]) is None
    assert Candidate.from_wire("garbage") is None


def test_offer_string_round_trip() -> None:
    o = Offer({"t": "hello", "v": 1, "pub": "abc", "cands": [["udp", "1.2.3.4", 5, "host"]]})
    s = o.to_string()
    assert s.startswith("pno1.") and Offer.from_string(s).data == o.data
    with pytest.raises(ValueError):
        Offer.from_string("nope")


def test_rank_paths_prefers_throughput_then_latency() -> None:
    class P:
        def __init__(self, m: str) -> None:
            self.method = m

    a, b, c, d = P("a"), P("b"), P("c"), P("d")
    rows = [
        (a, SpeedResult("a", 5.0, 100.0)),
        (b, SpeedResult("b", 1.0, 95.0)),
        (c, SpeedResult("c", 0.5, 10.0)),
        (d, SpeedResult("d", None, None, error="x")),
    ]
    order = [p.method for p, _ in rank_paths(rows)]  # type: ignore[arg-type]
    assert order == ["b", "a", "c", "d"]


def test_external_data_paths_are_off_by_default() -> None:
    cfg = Config()
    for m in ("relay", "turn-udp", "turn-tcp", "udp-teredo", "tcp-overlay"):
        assert not cfg.allows(m)
    assert cfg.allows("udp-host") and cfg.allows("tcp-host")
    on = Config(allow_external_data_paths=True)
    assert on.allows("udp-teredo") and on.allows("relay")
    explicit = Config(relays=["punchy://127.0.0.1:1"])
    assert explicit.allows("relay") and not explicit.allows("udp-overlay")


def test_public_stun_switch() -> None:
    assert Config().stun_list() == punchy.DEFAULT_STUN
    assert Config(use_public_stun=False).stun_list() == ()
    assert Config(use_public_stun=False, stun_servers=["127.0.0.1:3478"]).stun_list() == ("127.0.0.1:3478",)
    assert Config(stun_servers=["a:1"]).stun_list() == ("a:1",)


def test_config_validation() -> None:
    with pytest.raises(ValueError):
        Config(methods={"nope"}).validate()
    with pytest.raises(ValueError):
        Config(cipher="rot13").validate()


def test_turn_message_integrity() -> None:
    from punchy import turn

    key = turn.long_term_key("user", "realm", "pass")
    msg = turn.build(turn.ALLOCATE, 0, b"\x07" * 12, [(turn.A_TRANSPORT, b"\x11\x00\x00\x00")], key)
    parsed = turn.parse(msg)
    assert parsed is not None and parsed[0] == turn.ALLOCATE and turn.A_INTEGRITY in parsed[2]
    spec = turn.parse_turn_url("turn://u:p@example.com:3479?transport=tcp")
    assert (spec.host, spec.port, spec.transport, spec.username) == ("example.com", 3479, "tcp", "u")
