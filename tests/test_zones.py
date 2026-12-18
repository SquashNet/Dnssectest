"""Design section 5: build the zones in a temp dir and check each case."""
import json
import os
import stat

import dns.rdatatype as T
import pytest

from dnssectest.cases import CASES
from dnssectest.config import SETTINGS
from dnssectest.zones import N, build_lab, selfcheck

DOM = SETTINGS.domain
NOW = 1_800_000_000


@pytest.fixture(scope="module")
def plan(tmp_path_factory):
    d = tmp_path_factory.mktemp("lab")
    return build_lab(out_dir=str(d / "build"), keys_dir=str(d / "keys"))


@pytest.fixture(scope="module")
def results(plan):
    return selfcheck(plan)


def test_selfcheck_all_pass(results):
    bad = [r for r in results if not r[2]]
    assert not bad, bad


def test_selfcheck_covers_every_case(results):
    assert {r[0] for r in results} == {c.id for c in CASES} | {"domain"}


def ap(zone):
    return f"{zone}.{DOM}"


def www(zone):
    return N("www." + ap(zone))


def sigalgs(z, name, t):
    s = z.sigs(name, t)
    return sorted(x.algorithm for x in s) if s else []


def lab_ds(plan, apex):
    d = plan.zones[DOM].get(ap(apex), T.DS)
    return list(d) if d else []


def test_L1_ok(plan):
    assert sigalgs(plan.zone("L1"), www("ok"), T.A) == [13]


def test_L2_okrsa(plan):
    assert sigalgs(plan.zone("L2"), www("okrsa"), T.A) == [8]


def test_L3_plain(plan):
    assert plan.zone("L3").get(ap("plain"), T.DNSKEY) is None
    assert lab_ds(plan, "plain") == []
    assert plan.zones[DOM].get(ap("plain"), T.NSEC) is not None


def test_L4_badsig(plan, results):
    assert ("L4", "www A fails", True, "") in results
    assert ("L4", "www A validates with the byte restored", True, "") in results


def test_L5_nosig(plan):
    assert plan.zone("L5").sigs(www("nosig"), T.A) is None


def test_L6_expired(plan):
    s = plan.zone("L6").sigs(www("expired"), T.A)[0]
    assert s.expiration < plan.plan["built"]


def test_L7_future(plan):
    s = plan.zone("L7").sigs(www("future"), T.A)[0]
    assert s.inception > plan.plan["built"]


def test_L8_dsbad(plan, results):
    assert ("L8", "parent DS matches no DNSKEY", True, "") in results


def test_L9_nokey(plan):
    z = plan.zone("L9")
    assert z.get(ap("nokey"), T.DNSKEY) is None and z.sigs(www("nokey"), T.A)


def test_L10_stripped(plan):
    z = plan.zone("L10")
    assert z.sigs(www("stripped"), T.A) is None and lab_ds(plan, "stripped")


def test_L11_cstrip(plan):
    s = plan.zones[ap("strip")]
    assert s.get(ap("c.strip"), T.NS) is not None and s.get(ap("c.strip"), T.DS) is None
    assert all(s.get(n, T.NSEC) is None for n in s.names())
    assert sigalgs(plan.zone("L11"), www("c.strip"), T.A) == [13]


def test_L12_rsasha1(plan):
    assert sigalgs(plan.zone("L12"), www("rsasha1"), T.A) == [5]


def test_L13_alg100(plan):
    assert sigalgs(plan.zone("L13"), www("alg100"), T.A) == [100]
    assert [d.algorithm for d in lab_ds(plan, "alg100")] == [100]


def test_L14_digest100(plan):
    assert [d.digest_type for d in lab_ds(plan, "digest100")] == [100]


def test_L15_dgkeys(plan):
    assert sorted(d.algorithm for d in lab_ds(plan, "dgkeys")) == [8, 13]
    assert [k.algorithm for k in plan.zone("L15").get(ap("dgkeys"), T.DNSKEY)] == [8]


@pytest.mark.parametrize("cid", ["L16", "L17"])
def test_L16_L17_keys(plan, cid):
    """KSK and ZSK for both algorithms; DS only for the KSKs."""
    z = plan.zone(cid)
    keys = z.get(z.origin, T.DNSKEY)
    assert sorted((int(k.algorithm), int(k.flags)) for k in keys) == [(8, 256), (8, 257), (13, 256), (13, 257)]
    m = plan.plan["meta"][cid]
    ds = plan.zones[DOM].get(z.origin, T.DS)
    assert {(str(int(d.algorithm)), d.key_tag) for d in ds} == set(m["ksk"].items())


def test_L16_one_fault(plan):
    z, m = plan.zone("L16"), plan.plan["meta"]["L16"]
    over = {str(int(s.algorithm)): s.key_tag for s in z.sigs(z.origin, T.DNSKEY)}
    assert over == {"8": m["ksk"]["8"], "13": m["zsk"]["13"]}         # alg 13 by the ZSK
    for n, r in z.signable():
        if r.rdtype != T.DNSKEY:
            assert {str(int(s.algorithm)): s.key_tag for s in z.sigs(n, r.rdtype)} == m["zsk"]


def test_L17_one_fault(plan):
    z, m = plan.zone("L17"), plan.plan["meta"]["L17"]
    for n, r in z.signable():
        got = {str(int(s.algorithm)): s.key_tag for s in z.sigs(n, r.rdtype)}
        if r.rdtype == T.DNSKEY:
            assert got == m["ksk"]
        elif (n, r.rdtype) == (www("dginsecure"), T.A):
            assert got == {"8": m["zsk"]["8"]}                         # no alg 13 signature
        else:
            assert got == m["zsk"]


def test_L18_nsec(plan):
    assert N("nx." + ap("nsec")) not in plan.zone("L18").z.nodes


def test_L19_strip(plan):
    assert N("nx." + ap("strip")) not in plan.zone("L19").z.nodes


@pytest.mark.parametrize("cid,it", [("L20", 0), ("L21", 50), ("L22", 51),
                                    ("L23", 150), ("L24", 151), ("L25", 500)])
def test_nsec3(plan, cid, it):
    z = plan.zone(cid)
    assert z.get(z.origin, T.NSEC3PARAM)[0].iterations == it


def test_expect_json(plan):
    with open(os.path.join(plan.out_dir, "expect.json")) as f:
        checks = json.load(f)
    assert len(checks) == 4 * len(CASES)
    nx = [c for c in checks if c["check"] == "nx"]
    assert len(nx) == 25 and all(c["rcode"] == "NXDOMAIN" for c in nx)
    l19 = [c for c in nx if c["case"] == "L19"][0]
    assert "NSEC" in l19["absent"] and "NSEC3" in l19["absent"]


def test_ttl_and_names(plan):
    for z in plan.zones.values():
        for n in z.names():
            for r in z.z.nodes[n].rdatasets:
                assert r.ttl == 300 or r.rdtype == T.NSEC3PARAM or r.covers == T.NSEC3PARAM
                assert n.is_subdomain(N(DOM))
    ns = {r.target.to_text() for r in plan.zone("L1").get(ap("ok"), T.NS)}
    assert ns == set(SETTINGS.ns_names)


def test_keys_persist_and_signatures_move(tmp_path):
    a = build_lab(out_dir=str(tmp_path / "a"), keys_dir=str(tmp_path / "keys"), now=NOW)
    b = build_lab(out_dir=str(tmp_path / "b"), keys_dir=str(tmp_path / "keys"), now=NOW + 86400)
    assert a.plan["keys"] == b.plan["keys"] and a.plan["domain_ds"] == b.plan["domain_ds"]
    assert b.plan["expiration"] - a.plan["expiration"] == 86400
    assert a.plan["inception"] == NOW - 3600 and a.plan["expiration"] == NOW + 14 * 86400
    files = [f for d in (tmp_path / "keys").iterdir() for f in d.iterdir()]
    assert files and all(stat.S_IMODE(f.stat().st_mode) == 0o600 for f in files)
    for d in ("a", "b"):                     # no private key next to the zone files
        assert not any(b"PRIVATE" in f.read_bytes() for f in (tmp_path / d).rglob("*") if f.is_file())


def test_registrar_ds(plan):
    with open(os.path.join(plan.out_dir, "registrar_ds.txt")) as f:
        t = f.read()
    tag, alg, dt, digest = plan.plan["domain_ds"].split()
    assert (alg, dt) == ("13", "2") and tag in t and digest.upper() in t


def test_other_domain(tmp_path):
    """Nothing depends on the configured name."""
    p = build_lab("other.test", str(tmp_path / "b"), keys_dir=str(tmp_path / "k"))
    assert all(a.endswith("other.test.") for a in p.zones)
    assert all(r[2] for r in selfcheck(p))


def test_v1_folders_refused():
    for d in ("build", "results", "results_export/zones"):
        with pytest.raises(SystemExit):
            build_lab(out_dir=d)
