"""The public name server: every reply in expect.json, and each safety rule.
Only loopback is used."""
import json
import os
import random
import socket
import subprocess
import sys
import time

import dns.flags
import dns.message
import dns.query
import dns.rcode
import dns.rdatatype as T
import pytest

from dnssectest.authcheck import check_case, compare, server_checks
from dnssectest.authsrv import Authority, QueryLog, Responder, SourceLimiter, start
from dnssectest.config import SETTINGS
from dnssectest.zones import build_lab

DOM = SETTINGS.domain
OK = f"www.ok.{DOM}"


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    d = tmp_path_factory.mktemp("lab")
    out = str(d / "build")
    plan = build_lab(out_dir=out, keys_dir=str(d / "keys"))
    with open(os.path.join(out, "expect.json")) as f:
        return plan, Authority.from_build(out), json.load(f)


@pytest.fixture(scope="module")
def live(built, tmp_path_factory):
    log = str(tmp_path_factory.mktemp("log") / "q.log")
    us, ts = start(Responder(built[1], SourceLimiter(1e6, 1e6), QueryLog(log)), "127.0.0.1", 0)
    yield us.getsockname()[1], log
    ts.shutdown()


def ask(auth, name, rtype="A", **kw):
    kw.setdefault("want_dnssec", True)
    return auth.respond(dns.message.make_query(name, rtype, **kw))


def test_every_case_check(built):
    _, auth, checks = built
    bad = [(e["case"], e["check"], d) for e in checks
           if (d := compare(e, ask(auth, e["qname"], e["qtype"])))]
    assert len(checks) == 100 and not bad, bad


def test_udp_and_tcp(built, live):
    bad = [(e["case"], e["check"], t, d) for e in built[2] for t, d in check_case(e, "127.0.0.1", live[0]) if d]
    assert not bad, bad
    assert all(ok for _, ok in server_checks("127.0.0.1", live[0], DOM))


def test_ds_comes_from_the_parent(built):
    _, auth, _ = built
    r = ask(auth, f"ok.{DOM}", "DS")
    sig = [x for x in r.answer if x.rdtype == T.RRSIG][0][0]
    assert sig.signer.to_text() == DOM and r.flags & dns.flags.AA
    r = ask(auth, f"plain.{DOM}", "DS")                   # no DS: NSEC proof from the domain
    assert not r.answer and {x.name.to_text() for x in r.authority if x.rdtype == T.NSEC} == {f"plain.{DOM}"}
    r = ask(auth, f"c.strip.{DOM}", "DS")                 # parent is the strip zone, without a proof
    assert not r.answer and not any(x.rdtype == T.NSEC for x in r.authority)
    assert {x.name.to_text() for x in r.authority if x.rdtype == T.SOA} == {f"strip.{DOM}"}


def test_ds_of_the_domain_is_nodata(built):
    r = ask(built[1], DOM, "DS")
    assert r.rcode() == 0 and not r.answer and any(x.rdtype == T.NSEC for x in r.authority)


def test_deepest_zone_answers(built):
    for name, apex in ((f"c.strip.{DOM}", f"c.strip.{DOM}"), (f"nx.strip.{DOM}", f"strip.{DOM}"), (f"nx.{DOM}", DOM)):
        r = ask(built[1], name, "TXT")
        assert [x.name.to_text() for x in r.authority if x.rdtype == T.SOA] == [apex]


@pytest.mark.parametrize("name", [OK, f"nx.ok.{DOM}", f"nx.n3i0.{DOM}", f"ok.{DOM}"])
def test_dnssec_records_only_with_do(built, name):
    r = ask(built[1], name, want_dnssec=False, use_edns=0)
    assert not any(x.rdtype in (T.RRSIG, T.NSEC, T.NSEC3) for x in r.answer + r.authority)
    assert any(x.rdtype == T.RRSIG for x in (lambda q: q.answer + q.authority)(ask(built[1], name)))


def test_refused_and_flags(built):
    _, auth, _ = built
    parent = DOM.split(".", 1)[1]
    for name in ("www.outside.invalid.", parent or ".", "."):
        r = ask(auth, name)
        assert r.rcode() == dns.rcode.REFUSED and not r.flags & dns.flags.AA and not r.answer + r.authority
    for t in ("ANY", "AXFR", "IXFR"):
        q = dns.message.make_query(OK, "A")
        q.question[0].rdtype = T.from_text(t)
        r = auth.respond(q)
        assert r.rcode() == dns.rcode.REFUSED and not r.answer
    r = ask(auth, OK)
    assert r.flags & dns.flags.AA and not r.flags & dns.flags.RA


def test_question_case_is_kept(built):
    """0x20: the letters of the question come back unchanged, in wire form."""
    name = "".join(random.choice((c.upper(), c.lower())) for c in OK)
    name = "W" + name[1:] if name.islower() else name
    q = dns.message.make_query(name, "A", want_dnssec=True)
    wire = q.to_wire()
    out = Responder(built[1]).handle(wire, "198.51.100.1", True)
    n = len(q.question[0].name.to_wire()) + 4
    assert out[12:12 + n] == wire[12:12 + n]
    assert dns.message.from_wire(out).answer[0][0].address == "192.0.2.1"


def test_truncation_over_udp(built):
    resp = Responder(built[1])
    name = f"dgsigs.{DOM}"
    full = resp.handle(dns.message.make_query(name, "DNSKEY", want_dnssec=True, payload=4096).to_wire(),
                       "198.51.100.1", False)
    assert len(full) > 512
    for payload in (512, 100):                              # below 512 counts as 512
        q = dns.message.make_query(name, "DNSKEY", want_dnssec=True, payload=payload)
        out = resp.handle(q.to_wire(), "198.51.100.1", True)
        r = dns.message.from_wire(out)
        assert r.flags & dns.flags.TC and not r.answer and len(out) <= 512
    noedns = dns.message.make_query(name, "DNSKEY")
    assert len(resp.handle(noedns.to_wire(), "198.51.100.1", True)) <= 512


def test_never_more_than_1232_over_udp(built, monkeypatch):
    import dnssectest.authsrv as a
    monkeypatch.setattr(a, "MAX_UDP", 900)                  # make the largest reply too big
    q = dns.message.make_query(f"dgsigs.{DOM}", "DNSKEY", want_dnssec=True, payload=65000)
    out = Responder(built[1]).handle(q.to_wire(), "198.51.100.1", True)
    assert len(out) <= 900 and dns.message.from_wire(out).flags & dns.flags.TC


def test_rate_limit(built):
    t = [0.0]
    resp = Responder(built[1], SourceLimiter(rate=2, burst=5, clock=lambda: t[0]))
    wire = dns.message.make_query(OK, "A", want_dnssec=True).to_wire()
    outs = [resp.handle(wire, "198.51.100.1", True) for _ in range(8)]
    limited = [bool(dns.message.from_wire(o).flags & dns.flags.TC) for o in outs]
    assert limited == [False] * 5 + [True] * 3
    assert all(len(o) <= len(wire) for o in outs[5:])       # no amplification
    assert not dns.message.from_wire(outs[5]).answer
    assert not dns.message.from_wire(resp.handle(wire, "198.51.100.2", True)).flags & dns.flags.TC
    assert dns.message.from_wire(resp.handle(wire, "198.51.100.1", False)).answer     # TCP still works
    t[0] = 1.0
    assert dns.message.from_wire(resp.handle(wire, "198.51.100.1", True)).answer


def test_limiter_memory_is_bounded():
    lim = SourceLimiter(max_sources=100)
    for i in range(1000):
        lim.allow(f"s{i}")
    assert len(lim.buckets) == 100


def test_malformed_packets(built, live):
    port = live[0]
    good = dns.message.make_query(OK, "A", want_dnssec=True).to_wire()
    rnd = random.Random(1)
    junk = [b"", b"\0", good[:11], good[:20], b"\xff" * 12, good + b"x" * 50]
    junk += [bytes(rnd.randrange(256) for _ in range(rnd.randrange(80))) for _ in range(200)]
    for _ in range(300):
        b = bytearray(good)
        b[rnd.randrange(len(b))] = rnd.randrange(256)
        junk.append(bytes(b))
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for j in junk:
        s.sendto(j, ("127.0.0.1", port))
    s.close()
    for j in junk[:40]:
        with socket.create_connection(("127.0.0.1", port), timeout=2) as c:
            c.sendall(len(j).to_bytes(2, "big") + j)
    with socket.create_connection(("127.0.0.1", port), timeout=2) as c:
        c.sendall(b"\xff\xff" + good)                        # length that never arrives
    time.sleep(0.3)
    q = dns.message.make_query(OK, "A")
    assert dns.query.udp(q, "127.0.0.1", port=port, timeout=2).answer
    assert dns.query.tcp(q, "127.0.0.1", port=port, timeout=2).answer


def test_replies_are_never_answered(built):
    q = dns.message.make_query(OK, "A")
    q.flags |= dns.flags.QR
    assert Responder(built[1]).handle(q.to_wire(), "198.51.100.1", True) is None


def test_query_log(live):
    port, log = live
    dns.query.udp(dns.message.make_query(f"r7.ok.{DOM}", "A"), "127.0.0.1", port=port, timeout=2)
    with open(log) as f:
        line = [l for l in f if f"r7.ok.{DOM}" in l][0].rstrip("\n").split("\t")
    assert line[0].startswith("20") and line[1:6] == ["127.0.0.1", "udp", f"r7.ok.{DOM}", "A", "NXDOMAIN"]


def test_server_needs_no_key_code(built):
    """authsrv imports and answers on a host without the cryptography package,
    and loads neither the zone builder nor config.json."""
    code = ("import sys, dns._features as f; f._cache['dnssec'] = False\n"
            "import dns.message\n"
            "from dnssectest.authsrv import Authority\n"
            f"a = Authority.from_build({built[0].out_dir!r})\n"
            f"r = a.respond(dns.message.make_query('nx.n3i500.{DOM}', 'A', want_dnssec=True))\n"
            "assert r.rcode() == 3 and any(x.rdtype == 50 for x in r.authority) and any(x.rdtype == 46 and x.covers == 50 for x in r.authority), r\n"
            "bad = {'cryptography', 'dnssectest.zones', 'dnssectest.config'} & set(sys.modules)\n"
            "assert not bad, bad")
    subprocess.run([sys.executable, "-c", code], check=True)
