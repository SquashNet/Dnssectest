import pytest

from dnssectest.cases import V1, V2, V3, by_id
from dnssectest.classify import Outcome, outcome, problems, profile, scores, verdict


def obs(rcode="NOERROR", ad=False, rrsig=False, answers=("192.0.2.1",)):
    return {"rcode": rcode, "ad": ad, "has_rrsig": rrsig, "answers": list(answers)}


@pytest.mark.parametrize("o,exp", [
    (obs(ad=True), Outcome.SECURE),
    (obs(), Outcome.INSECURE),
    (obs("NXDOMAIN", ad=True, answers=()), Outcome.SECURE),
    (obs("SERVFAIL", answers=()), Outcome.SERVFAIL),
    (obs("REFUSED", answers=()), Outcome.OTHER),
    (obs("", answers=()), Outcome.NO_REPLY),
])
def test_outcome(o, exp):
    assert outcome(o) == exp


@pytest.mark.parametrize("cid,var,o,exp", [
    ("L1", V1, obs(ad=True, rrsig=True), "PASS"),
    ("L1", V1, obs(), "FAIL"),
    ("L1", V3, obs(), "PASS"),
    ("L1", V3, obs(rrsig=True), "FAIL"),             # RRSIG without DO
    ("L1", V3, obs(ad=True), "FAIL"),                # AD without DO or AD
    ("L1", V1, obs(ad=True, answers=("192.0.2.9",)), "FAIL"),   # wrong address
    ("L3", V1, obs(answers=("192.0.2.3",)), "PASS"),
    ("L4", V1, obs("SERVFAIL", answers=()), "PASS"),
    ("L4", V1, obs(answers=("192.0.2.4",)), "FAIL"),
    ("L4", V2, obs(answers=("192.0.2.4",)), "PASS"),
    ("L4", V2, obs(ad=True, answers=("192.0.2.4",)), "FAIL"),
    ("L4", V3, obs("SERVFAIL", answers=()), "PASS"),
    ("L12", V1, obs(ad=True, answers=("192.0.2.12",)), "ALLOWED"),
    ("L12", V1, obs("SERVFAIL", answers=()), "FAIL"),
    ("L13", V1, obs(answers=("192.0.2.13",)), "PASS"),
    ("L15", V1, obs("SERVFAIL", answers=()), "ALLOWED"),
    ("L15", V1, obs(ad=True, answers=("192.0.2.15",)), "ALLOWED"),
    ("L17", V1, obs(answers=("192.0.2.17",)), "FAIL"),
    ("L18", V1, obs("NXDOMAIN", ad=True, answers=()), "PASS"),
    ("L18", V1, obs("NOERROR", ad=True, answers=()), "FAIL"),  # wrong rcode
    ("L20", V1, obs("NXDOMAIN", ad=True, answers=()), "PASS"),
    ("L25", V1, obs("NXDOMAIN", answers=()), "ALLOWED"),
    ("L25", V3, obs("SERVFAIL", answers=()), "ALLOWED"),
])
def test_verdict(cid, var, o, exp):
    assert verdict(by_id(cid), var, outcome(o), o) == exp


def test_problems_flag_wrong_address():
    assert problems(by_id("L1"), V1, obs(ad=True, answers=("10.0.0.1",)))


def rows(**v1):
    return [{"case": c, "variant": "V1", "outcome": o} for c, o in v1.items()]


def test_profile():
    assert profile(rows(L1="SECURE", L4="SERVFAIL", L8="SERVFAIL")) == "validating"
    assert profile(rows(L1="INSECURE", L4="INSECURE", L8="INSECURE")) == "not validating"
    assert profile(rows(L1="SECURE", L4="SECURE", L8="SERVFAIL")) == "unsafe"
    assert profile(rows(L1="SECURE", L4="SERVFAIL", L8="NO_REPLY")) == "partial"
    assert profile(rows(L1="OTHER", L4="OTHER", L8="NO_REPLY")) == "no data"
    v2 = {"case": "L4", "variant": "V2", "outcome": "SECURE"}
    good = rows(L1="SECURE", L4="SERVFAIL", L8="SERVFAIL")
    assert profile(good + [v2]) == "unsafe"
    # L17 SECURE is what the RFC expects: it does not make a resolver unsafe
    assert profile(good + rows(L17="SECURE")) == "validating"


def test_scores():
    assert scores("L16", "SECURE") == {"rfc": "PASS", "slides": "FAIL"}
    assert scores("L17", "SERVFAIL") == {"rfc": "FAIL", "slides": "PASS"}
    assert scores("L15", "INSECURE") == {"rfc": "FAIL", "slides": "FAIL"}
    assert scores("L15", "NO_REPLY") == {"rfc": "NO REPLY", "slides": "NO REPLY"}
    assert scores("L1", "SECURE") == {}
