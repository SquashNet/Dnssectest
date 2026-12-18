"""Test cases and variants (design v2, sections 2 to 4). One list, CASES, for
the lab and for the open resolvers; the domain comes from config.json.

Outcomes are plain strings so this module needs only the standard library:
SECURE, INSECURE, SERVFAIL, OTHER, NO_REPLY.
"""
from dataclasses import dataclass, field

from .config import SETTINGS

SECURE, INSECURE, SERVFAIL, OTHER, NO_REPLY = (
    "SECURE", "INSECURE", "SERVFAIL", "OTHER", "NO_REPLY")

@dataclass(frozen=True)
class Variant:
    name: str
    do: bool
    cd: bool


V1 = Variant("V1", do=True, cd=False)
V2 = Variant("V2", do=True, cd=True)
V3 = Variant("V3", do=False, cd=False)   # EDNS present, DO clear
VARIANTS = (V1, V2, V3)


@dataclass(frozen=True)
class Case:
    id: str
    zone: str            # zone apex, absolute
    qname: str           # absolute query name
    qtype: str
    build: str           # how the zone is built
    required: tuple      # outcomes the RFCs accept in V1
    slide: str
    kind: str = "valid"  # valid | insecure | broken | choice
    rcode: str = "NOERROR"   # expected RCODE when the data is returned
    addr: str = ""       # expected answer address (lab www cases)
    note: str = ""
    ede: tuple = field(default=())   # EDE codes the design names
    rfc: str = ""        # L15 to L17: outcome RFC 6840 5.11 expects in V1
    slides: str = ""     # L15 to L17: outcome the slides' prevention expects


@dataclass(frozen=True)
class Required:
    """PASS if the outcome is in passing; ALLOWED if in allowed; else FAIL."""
    passing: frozenset
    allowed: frozenset = frozenset()


S, I, F = SECURE, INSECURE, SERVFAIL
_TWO = "RFC 6840 5.11 SECURE; slides SERVFAIL; INSECURE means validation was switched off"


def make_cases(domain):
    domain = domain.rstrip(".") + "."

    def lab(n, zone, build, required, slide, kind, nx=False, ede=(), note="", rfc="", slides=""):
        apex = f"{zone}.{domain}"
        return Case(f"L{n}", apex, f"nx.{apex}" if nx else f"www.{apex}", "A", build,
                    tuple(required), slide, kind, "NXDOMAIN" if nx else "NOERROR",
                    "" if nx else f"192.0.2.{n}", note, tuple(ede), rfc, slides)

    return (
        lab(1, "ok", "correct, DS at parent", [S], "RRSIG, DS and DNSKEY RRs", "valid"),
        lab(2, "okrsa", "correct, RSASHA256 2048", [S], "control for L12, L15, L16, L17", "valid"),
        lab(3, "plain", "unsigned, parent NSEC proves no DS", [I], "proof of no (signed) RR", "insecure"),
        lab(4, "badsig", "one byte of the www A RRSIG flipped", [F], "RRSIG", "broken", ede=(6,)),
        lab(5, "nosig", "www A has no RRSIG", [F], "downgrade attack 4", "broken", ede=(10,)),
        lab(6, "expired", "www A RRSIG expired one day ago", [F], "RRSIG validity period", "broken", ede=(7,)),
        lab(7, "future", "www A RRSIG valid from 7 days ahead", [F], "RRSIG validity period", "broken", ede=(8,)),
        lab(8, "dsbad", "parent DS is the hash of another key", [F], "DS", "broken", ede=(6, 9)),
        lab(9, "nokey", "DS at parent, RRSIGs, no DNSKEY", [F], "downgrade attack 3", "broken", ede=(9,)),
        lab(10, "stripped", "DS at parent, zone has no DNSSEC records", [F], "downgrade attack 4", "broken", ede=(10,)),
        lab(11, "c.strip", "child signed, no DS, parent zone strip has no NSEC", [F], "downgrade attack 4", "broken", ede=(12,)),
        lab(12, "rsasha1", "RSASHA1 2048 only", [S, I], "DNSKEY (alg 5)", "choice", ede=(1,),
            note="SECURE if alg 5 supported, else INSECURE; SERVFAIL fails"),
        lab(13, "alg100", "DS, DNSKEY, RRSIG all algorithm 100", [I], "cipher agility", "insecure", ede=(1,)),
        lab(14, "digest100", "DS digest type 100", [I], "DS", "insecure", ede=(2,)),
        lab(15, "dgkeys", "DS alg 13 and alg 8; zone has the alg 8 key only", [S, F], "downgrade attack 1",
            "choice", note=_TWO, rfc=S, slides=F),
        lab(16, "dgsigs", "KSK and ZSK for alg 8 and 13; alg 13 RRSIG over DNSKEY made by the ZSK, not the KSK",
            [S, F], "downgrade attack 2* (slide 112, not verified)", "choice", note=_TWO, rfc=S, slides=F),
        lab(17, "dginsecure", "KSK and ZSK for alg 8 and 13; www A signed by the alg 8 ZSK only",
            [S, F], "downgrade attack 3 (attack 2 in the Fall 2025 deck)", "choice", note=_TWO, rfc=S, slides=F),
        lab(18, "nsec", "NXDOMAIN with valid NSEC proof", [S], "NSEC RR", "valid", nx=True),
        lab(19, "strip", "NXDOMAIN with no NSEC proof", [F], "proof of no (signed) RR", "broken", nx=True, ede=(12,)),
        lab(20, "n3i0", "NSEC3 NXDOMAIN, 0 iterations", [S], "NSEC3 iterations", "valid", nx=True),
    ) + tuple(
        lab(n, f"n3i{it}", f"NSEC3 NXDOMAIN, {it} iterations", [S, I, F], "NSEC3 iterations", "choice",
            nx=True, ede=(27,), note="SECURE up to the limit; above it INSECURE or SERVFAIL (RFC 9276)")
        for n, it in ((21, 50), (22, 51), (23, 150), (24, 151), (25, 500))
    )


NSEC3_ITERATIONS = {"L20": 0, "L21": 50, "L22": 51, "L23": 150, "L24": 151, "L25": 500}

CASES = make_cases(SETTINGS.domain)
ALL_CASES = {c.id: c for c in CASES}
DOWNGRADE = ("L15", "L16", "L17")        # scored against the RFCs and the slides

PUBLIC_SERVICES = ("8.8.8.8", "1.1.1.1", "9.9.9.9", "208.67.222.222",
                   "94.140.14.14", "77.88.8.8")


def required_outcome(case, variant):
    """Outcome(s) the RFCs require for a case in a variant.

    V1: the design table. Two or more acceptable outcomes give ALLOWED.
    V2 (CD set, RFC 4035 3.2.2): the data must come back. Broken and
    insecure cases must not carry AD; valid and choice cases may.
    V3 (no DO, RFC 3225): no RRSIGs and AD clear (the query sets neither DO
    nor AD), so accepted data is INSECURE; broken cases still SERVFAIL.
    """
    req = frozenset(case.required)
    if variant.name == "V1":
        return Required(req) if len(req) == 1 else Required(frozenset(), req)
    if variant.name == "V2":
        if case.kind in ("broken", "insecure"):
            return Required(frozenset({INSECURE}))
        return Required(frozenset({SECURE, INSECURE}))
    # V3
    if case.kind == "broken":
        return Required(frozenset({SERVFAIL}))
    if case.kind == "choice" and SERVFAIL in req:
        return Required(frozenset(), frozenset({INSECURE, SERVFAIL}))
    return Required(frozenset({INSECURE}))


def by_id(case_id):
    return ALL_CASES[case_id]
