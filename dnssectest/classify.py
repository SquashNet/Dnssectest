"""Result classifier (design section 2). Standard library only."""
from enum import Enum

from .cases import ALL_CASES, VARIANTS, required_outcome


class Outcome(str, Enum):
    SECURE = "SECURE"
    INSECURE = "INSECURE"
    SERVFAIL = "SERVFAIL"
    OTHER = "OTHER"
    NO_REPLY = "NO_REPLY"


def _get(obs, k, default=None):
    return obs.get(k, default) if isinstance(obs, dict) else getattr(obs, k, default)


def outcome(obs):
    rc = _get(obs, "rcode") or ""
    if not rc:
        return Outcome.NO_REPLY
    if rc == "SERVFAIL":
        return Outcome.SERVFAIL
    if rc in ("NOERROR", "NXDOMAIN"):
        return Outcome.SECURE if _get(obs, "ad") else Outcome.INSECURE
    return Outcome.OTHER


def problems(case, variant, obs):
    """Protocol problems in a data reply, independent of the outcome table:
    wrong answer address, wrong RCODE, RRSIGs without DO."""
    out = []
    oc = outcome(obs)
    if oc not in (Outcome.SECURE, Outcome.INSECURE):
        return out
    rc = _get(obs, "rcode")
    if rc != case.rcode:
        out.append(f"rcode {rc}, expected {case.rcode}")
    if case.addr and rc == "NOERROR" and _get(obs, "answers", []) != [case.addr]:
        out.append(f"wrong answer {_get(obs, 'answers', [])}, expected {case.addr}")
    if not variant.do and _get(obs, "has_rrsig"):
        out.append("RRSIG returned without DO")
    return out


def verdict(case, variant, oc, obs=None):
    """PASS, ALLOWED or FAIL. With obs, a protocol problem also fails."""
    if isinstance(case, str):
        case = ALL_CASES[case]
    if isinstance(variant, str):
        variant = {v.name: v for v in VARIANTS}[variant]
    oc = Outcome(oc)
    if obs is not None and problems(case, variant, obs):
        return "FAIL"
    req = required_outcome(case, variant)
    if oc.value in req.passing:
        return "PASS"
    if oc.value in req.allowed:
        return "ALLOWED"
    return "FAIL"


def scores(case, oc):
    """L15 to L17 in V1, judged twice: {"rfc": ..., "slides": ...} with PASS,
    FAIL, or NO REPLY. Empty for every other case."""
    if isinstance(case, str):
        case = ALL_CASES[case]
    if not case.rfc:
        return {}
    oc = Outcome(oc)
    if oc == Outcome.NO_REPLY:
        return {"rfc": "NO REPLY", "slides": "NO REPLY"}
    return {"rfc": "PASS" if oc.value == case.rfc else "FAIL",
            "slides": "PASS" if oc.value == case.slides else "FAIL"}


def profile(observations):
    """Part B profile of one open resolver from rows with case, variant,
    outcome: unsafe (AD on any broken name), validating (L1 SECURE, L4 and
    L8 SERVFAIL), not validating (L4 or L8 answered), else partial. A resolver
    that never returned data for any name is "no data"."""
    v1 = {r["case"]: r["outcome"] for r in observations if r["variant"] == "V1"}
    if not any(o in ("SECURE", "INSECURE") for o in v1.values()):
        return "no data"          # replies, but never answers: says nothing about DNSSEC
    for r in observations:
        c = ALL_CASES.get(r["case"])
        if c and c.kind == "broken" and r["outcome"] == "SECURE":
            return "unsafe"
    if v1.get("L1") == "SECURE" and v1.get("L4") == "SERVFAIL" and v1.get("L8") == "SERVFAIL":
        return "validating"
    if v1.get("L4") in ("SECURE", "INSECURE") or v1.get("L8") in ("SECURE", "INSECURE"):
        return "not validating"
    return "partial"
