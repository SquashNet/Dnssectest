from dnssectest.cases import (CASES, INSECURE, SECURE, SERVFAIL, V1, V2, V3, by_id,
                              make_cases, required_outcome)
from dnssectest.config import SETTINGS, Settings


def test_counts():
    assert [c.id for c in CASES] == [f"L{n}" for n in range(1, 26)]
    assert all(c.zone.endswith("." + SETTINGS.domain) for c in CASES)
    assert [c.id for c in CASES if c.kind == "broken"] == [f"L{n}" for n in (*range(4, 12), 19)]


def test_domain_is_a_setting():
    assert make_cases("other.test")[0].qname == "www.ok.other.test."
    s = Settings("Other.Test", "203.0.113.5", "203.0.113.6", ["ns1", "ns2.other.test"])
    assert s.ns_addresses() == [("ns1.other.test.", "203.0.113.5"), ("ns2.other.test.", "203.0.113.6")]
    assert not s.offline and Settings("a.test", "192.0.2.53").offline


def test_required():
    assert required_outcome(by_id("L1"), V1).passing == {SECURE}
    assert required_outcome(by_id("L4"), V2).passing == {INSECURE}
    assert required_outcome(by_id("L4"), V3).passing == {SERVFAIL}
    assert required_outcome(by_id("L1"), V3).passing == {INSECURE}
    for cid in ("L15", "L16", "L17"):
        r = required_outcome(by_id(cid), V1)
        assert r.passing == frozenset() and r.allowed == {SECURE, SERVFAIL}
        assert (by_id(cid).rfc, by_id(cid).slides) == (SECURE, SERVFAIL)
    assert required_outcome(by_id("L12"), V1).allowed == {SECURE, INSECURE}
