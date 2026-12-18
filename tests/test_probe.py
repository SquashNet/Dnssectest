"""Prober on synthetic replies; a silent server gives NO REPLY."""
import socket
import threading

import dns.edns
import dns.flags
import dns.message
import dns.query
import dns.rrset

from dnssectest.probe import Prober, parse_reply


def reply(ad=False, rrsig=False, ede=None, rcode=0):
    q = dns.message.make_query("www.ok.test.", "A", want_dnssec=True)
    r = dns.message.make_response(q)
    r.set_rcode(rcode)
    if ad:
        r.flags |= dns.flags.AD
    r.answer.append(dns.rrset.from_text("www.ok.test.", 300, "IN", "A", "192.0.2.1"))
    if rrsig:
        r.answer.append(dns.rrset.from_text(
            "www.ok.test.", 300, "IN", "RRSIG",
            "A 13 3 300 20261226000000 20261212000000 1 ok.test. AAAA"))
    if ede is not None:
        r.use_edns(0, dns.flags.DO, 1232, options=[dns.edns.EDEOption(ede, "why")])
    return dns.message.from_wire(r.to_wire())


def test_ad_set_and_clear():
    assert parse_reply(reply(ad=True))["ad"] is True
    assert parse_reply(reply(ad=False))["ad"] is False


def test_rrsig_present():
    p = parse_reply(reply(rrsig=True))
    assert p["has_rrsig"] and p["answers"] == ["192.0.2.1"]
    assert parse_reply(reply())["has_rrsig"] is False


def test_ede_7():
    p = parse_reply(reply(ede=7, rcode=2))
    assert p["rcode"] == "SERVFAIL" and p["ede"] == [[7, "why"]]


def test_query_bits():
    p = Prober()
    q = p.make_query("x.test.", "A", do=True, cd=True)
    assert q.flags & dns.flags.RD and q.flags & dns.flags.CD and q.ednsflags & dns.flags.DO
    q3 = p.make_query("x.test.", "A", do=False, cd=False)
    assert q3.flags & dns.flags.RD and q3.edns == 0 and not q3.ednsflags & dns.flags.DO and not q3.flags & dns.flags.CD


def test_silent_server_no_reply():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    try:
        obs = Prober(timeout=0.3, tries=2, port=port).observe("127.0.0.1", "www.ok.test.")
    finally:
        s.close()
    assert obs.rcode == "" and obs.tries == 2 and obs.reason == "no reply"


def test_one_query_to_the_resolver_only(monkeypatch):
    """The prober is a stub: one packet, RD set, to the address under test."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    got = []

    def server():
        data, peer = s.recvfrom(4096)
        got.append(data)
        s.sendto(dns.message.make_response(dns.message.from_wire(data)).to_wire(), peer)

    th = threading.Thread(target=server)
    th.start()
    asked = []
    real = dns.query.udp
    monkeypatch.setattr(dns.query, "udp", lambda m, where, **k: asked.append(where) or real(m, where, **k))
    obs = Prober(timeout=2, port=s.getsockname()[1]).observe("127.0.0.1", "www.ok.test.")
    th.join()
    s.close()
    assert obs.rcode == "NOERROR" and asked == ["127.0.0.1"] and len(got) == 1
    assert dns.message.from_wire(got[0]).flags & dns.flags.RD
