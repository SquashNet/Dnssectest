"""Zone builder (design v2, section 3). Runs in the tools container.

Builds the zone of the domain (it takes the place of the first version's lab.)
and every case zone below it, signs them with dnspython and writes zone files,
plan.json, expect.json and registrar_ds.txt. The chain above the domain is the
real TLD and the real root.

Keys are persistent: each is generated once, kept in keys/<domain>/ with mode
600 and reused by every later build.
"""
import base64
import datetime
import hashlib
import json
import os
import secrets

import dns.dnssec
import dns.name
import dns.rdataset
import dns.rdatatype as T
from dns.rdtypes.ANY.RRSIG import RRSIG
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from .cases import NSEC3_ITERATIONS, make_cases
from .config import KEYS_DIR, SETTINGS, writable
from .zonefile import (IN, TTL, LabPlan, N, Zone, covering_nsec, nsec3_match_or_cover,
                       nsec3_owners, rd)

DAY = 86400
POLICY = dns.dnssec.allow_all_policy
DNSSEC_TYPES = (T.RRSIG, T.NSEC, T.NSEC3, T.NSEC3PARAM, T.DNSKEY)
# L16: the algorithm whose RRSIG over DNSKEY is made by its ZSK. 13 is inferred
# from "attack 2*"; to be checked against slide 112.
L16_WRONG_ALG = 13


# ---------------------------------------------------------------- keys
class Key:
    """A zone key. flags 257 (KSK or the one combined key) or 256 (ZSK).
    fake keys carry random bytes (algorithm 100)."""

    def __init__(self, alg, private, dnskey, fake=False):
        self.alg, self.private, self.dnskey, self.is_fake = alg, private, dnskey, fake

    @classmethod
    def from_private(cls, alg, priv, ksk=True):
        return cls(alg, priv, dns.dnssec.make_dnskey(priv.public_key(), alg, flags=257 if ksk else 256))

    @classmethod
    def generate(cls, alg, ksk=True):
        if alg == 13:
            priv = ec.generate_private_key(ec.SECP256R1())
        elif alg in (5, 8):
            priv = rsa.generate_private_key(65537, 2048)
        else:
            raise ValueError(f"no generator for algorithm {alg}")
        return cls.from_private(alg, priv, ksk)

    @classmethod
    def fake(cls, alg=100):
        text = f"257 3 {alg} " + base64.b64encode(secrets.token_bytes(64)).decode()
        return cls(alg, None, rd(T.DNSKEY, text), fake=True)

    @property
    def tag(self):
        return dns.dnssec.key_id(self.dnskey)

    def ds(self, owner, digest_type=2):
        real = dns.dnssec.make_ds(owner, self.dnskey, "SHA256", policy=POLICY)
        if digest_type == 2:
            return real
        # unassigned digest type: real SHA256 bytes under an unknown type number
        return rd(T.DS, f"{self.tag} {self.alg} {digest_type} {real.digest.hex()}")

    def sign(self, owner, rdataset, signer, inception, expiration):
        if self.is_fake:
            labels = len(owner) - 1 - (1 if owner.labels[0] == b"*" else 0)
            return RRSIG(IN, T.RRSIG, rdataset.rdtype, self.alg, labels, rdataset.ttl,
                         int(expiration), int(inception), self.tag, signer,
                         secrets.token_bytes(64))
        return dns.dnssec.sign((owner, rdataset), self.private, signer, self.dnskey,
                               inception=inception, expiration=expiration, policy=POLICY)


class KeyStore:
    """keys/<domain>/<name>.<alg>.<role>.pem, generated on first use."""

    def __init__(self, path):
        self.path = path
        os.makedirs(path, mode=0o700, exist_ok=True)

    def _save(self, fn, data):
        fd = os.open(fn, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)

    def get(self, name, alg=13, role="csk"):
        ksk = role != "zsk"
        fn = os.path.join(self.path, f"{name}.{alg}.{role}.pem")
        if not os.path.exists(fn):
            k = Key.generate(alg, ksk)
            self._save(fn, k.private.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8,
                                                   ser.NoEncryption()))
        with open(fn, "rb") as f:
            return Key.from_private(alg, ser.load_pem_private_key(f.read(), None), ksk)

    def fake(self, name, alg=100):
        fn = os.path.join(self.path, f"{name}.{alg}.fake.txt")
        if not os.path.exists(fn):
            self._save(fn, Key.fake(alg).dnskey.to_text().encode())
        with open(fn) as f:
            return Key(alg, None, rd(T.DNSKEY, f.read()), fake=True)


# ---------------------------------------------------------------- mutations
def flip_sig_byte(zone, name, rtype, index=10):
    sigs = zone.sigs(name, rtype)
    old = sigs[0]
    sig = bytearray(old.signature)
    sig[index] ^= 0x01
    new = old.replace(signature=bytes(sig))
    zone.remove(name, T.RRSIG, rtype)
    zone.add_rdata(name, new, sigs.ttl)


def drop_rrsig(zone, name, rtype):
    zone.remove(name, T.RRSIG, rtype)


def drop_dnskey(zone):
    zone.remove(zone.origin, T.DNSKEY)
    zone.remove(zone.origin, T.RRSIG, T.DNSKEY)


def strip_dnssec(zone):
    for n in zone.names():
        for r in list(zone.z.nodes[n].rdatasets):
            if r.rdtype in DNSSEC_TYPES:
                zone.remove(n, r.rdtype, r.covers)
    for n in zone.names():
        if not zone.z.nodes[n].rdatasets:
            del zone.z.nodes[n]


def drop_nsec(zone):
    for n in zone.names():
        for t in (T.NSEC, T.NSEC3):
            zone.remove(n, t)
            zone.remove(n, T.RRSIG, t)
    zone.remove(zone.origin, T.NSEC3PARAM)
    zone.remove(zone.origin, T.RRSIG, T.NSEC3PARAM)
    for n in zone.names():
        if not zone.z.nodes[n].rdatasets:
            del zone.z.nodes[n]

# ---------------------------------------------------------------- build
def build_lab(domain=None, out_dir="build_v2", now=None, keys_dir=None, settings=SETTINGS):
    """Build every zone and file into out_dir. Returns the LabPlan read back
    from the written files (so selfcheck checks what will be served)."""
    writable(out_dir)
    domain = (domain or settings.domain).rstrip(".") + "."
    cases = make_cases(domain)
    now = int(now if now is not None else datetime.datetime.now(datetime.timezone.utc).timestamp())
    inc, exp = now - 3600, now + 14 * DAY
    serial = int(datetime.datetime.fromtimestamp(now, datetime.timezone.utc).strftime("%Y%m%d")) * 100 + 1
    zdir = os.path.join(out_dir, "zones")
    os.makedirs(zdir, exist_ok=True)
    store = KeyStore(os.path.join(keys_dir or KEYS_DIR, domain.rstrip(".")))
    ns_addr = settings.ns_addresses() if domain == settings.domain else [("ns1." + domain, settings.ns_ip)]
    ns_names = [n for n, _ in ns_addr]

    zones = {}        # apex -> Zone
    parent_ds = {}    # apex -> DS rdata to put in the domain's zone
    meta = {}         # case id -> facts for selfcheck
    pubkeys = {}      # apex -> all key DNSKEY texts (published or not)
    by = {c.id: c for c in cases}

    def base(apex, n=None):
        z = Zone(apex)
        z.add(apex, T.SOA, f"{ns_names[0]} hostmaster.{domain} {serial} 3600 900 604800 {TTL}")
        for ns in ns_names:
            z.add(apex, T.NS, ns)
        if n:
            z.add("www." + apex, T.A, f"192.0.2.{n}")
        return z

    def keep(cid, z, ds, keys, **m):
        apex = by[cid].zone
        zones[apex] = z
        parent_ds[apex] = list(ds)
        pubkeys[apex] = [k.dnskey.to_text() for k in keys]
        meta[cid] = m

    def label(cid):
        return by[cid].zone[:-len(domain) - 1]

    def start(cid):
        return by[cid].zone, N("www." + by[cid].zone), base(by[cid].zone, int(cid[1:]))

    def signed(cid, keys, publish=None, nsec=True, **kw):
        """A zone that publishes `publish` (default: keys) and is signed by keys."""
        apex, www, z = start(cid)
        z.publish(keys if publish is None else publish)
        if nsec:
            z.add_nsec()
        z.sign(keys, inc, exp, **kw)
        return apex, www, z

    # correct zones: L1, L2, L12, L18; L14 differs only in its DS digest type
    for cid, alg, digest in (("L1", 13, 2), ("L2", 8, 2), ("L12", 5, 2), ("L18", 13, 2), ("L14", 13, 100)):
        k = store.get(label(cid), alg)
        apex, www, z = signed(cid, [k])
        keep(cid, z, [k.ds(apex, digest)], [k])

    # L3 plain: unsigned, no DS
    keep("L3", start("L3")[2], [], [])

    # L4 badsig, L5 nosig
    for cid in ("L4", "L5"):
        k = store.get(label(cid))
        apex, www, z = signed(cid, [k])
        if cid == "L4":
            z.mutate(flip_sig_byte, www, T.A, 10)
        else:
            z.mutate(drop_rrsig, www, T.A)
        keep(cid, z, [k.ds(apex)], [k], flip_index=10)

    # L6 expired, L7 future: only the www A RRSIG has the odd window
    for cid, w in (("L6", (now - 30 * DAY, now - DAY)), ("L7", (now + 7 * DAY, now + 37 * DAY))):
        k = store.get(label(cid))
        target = N("www." + by[cid].zone)
        apex, www, z = signed(cid, [k], window=lambda n, t, target=target, w=w:
                              w if (n, t) == (target, T.A) else None)
        keep(cid, z, [k.ds(apex)], [k], window=list(w))

    # L8 dsbad: DS of another key
    k, other = store.get(label("L8")), store.get(label("L8") + "-other")
    apex, www, z = signed("L8", [k])
    keep("L8", z, [other.ds(apex)], [k, other])

    # L9 nokey: signed, DNSKEY not published
    k = store.get(label("L9"))
    apex, www, z = signed("L9", [k], publish=[])
    keep("L9", z, [k.ds(apex)], [k])

    # L10 stripped: DS at parent, zone carries no DNSSEC records
    k = store.get(label("L10"))
    apex, www, z = signed("L10", [k])
    z.mutate(strip_dnssec)
    keep("L10", z, [k.ds(apex)], [k])

    # L19 strip: signed, no NSEC; also the parent of L11, delegated without DS
    k = store.get(label("L19"))
    apex, www, z = start("L19")
    z.publish([k])
    z.delegate(by["L11"].zone, ns_names)
    z.add_nsec()
    z.sign([k], inc, exp)
    z.mutate(drop_nsec)
    keep("L19", z, [k.ds(apex)], [k])

    # L11 c.strip: correct zone, no DS anywhere
    k = store.get(label("L11"))
    apex, www, z = signed("L11", [k])
    keep("L11", z, [], [k])

    # L13 alg100: everything algorithm 100
    kf = store.fake(label("L13"), 100)
    apex, www, z = signed("L13", [kf])
    keep("L13", z, [kf.ds(apex)], [kf])

    # L15 dgkeys: DS for alg 13 and alg 8; the zone has and signs with alg 8 only
    k13, k8 = store.get(label("L15"), 13), store.get(label("L15"), 8)
    apex, www, z = signed("L15", [k8])
    keep("L15", z, [k13.ds(apex), k8.ds(apex)], [k13, k8])

    # L16 dgsigs (attack 2*) and L17 dginsecure (attack 3): KSK and ZSK per algorithm
    for cid in ("L16", "L17"):
        ksk = {a: store.get(label(cid), a, "ksk") for a in (8, 13)}
        zsk = {a: store.get(label(cid), a, "zsk") for a in (8, 13)}
        every = [*ksk.values(), *zsk.values()]
        target = N("www." + by[cid].zone)
        over_dnskey = list(ksk.values())
        if cid == "L16":       # the one fault: this algorithm's ZSK signs instead of its KSK
            over_dnskey = [(zsk if a == L16_WRONG_ALG else ksk)[a] for a in (8, 13)]

        def which(n, t, cid=cid, target=target, over_dnskey=over_dnskey, zsk=zsk):
            if t == T.DNSKEY:
                return over_dnskey
            if cid == "L17" and (n, t) == (target, T.A):   # the one fault of L17
                return [zsk[8]]
            return list(zsk.values())

        apex, www, z = signed(cid, every, which=which)
        keep(cid, z, [k.ds(apex) for k in ksk.values()], every,
             ksk={a: k.tag for a, k in ksk.items()}, zsk={a: k.tag for a, k in zsk.items()},
             wrong_alg=L16_WRONG_ALG if cid == "L16" else None)

    # L20 to L25 NSEC3
    for cid, it in NSEC3_ITERATIONS.items():
        k = store.get(label(cid))
        apex, www, z = start(cid)
        z.publish([k])
        z.add_nsec3(it)
        z.sign([k], inc, exp)
        keep(cid, z, [k.ds(apex)], [k], iterations=it)

    # the domain itself: the parent of every case zone except c.strip
    kdom = store.get("domain")
    dom = base(domain)
    for name, ip in ns_addr:
        if N(name).is_subdomain(N(domain)):
            dom.add(name, T.A, ip)
    for apex in sorted(zones, key=N):
        if apex != by["L11"].zone:
            dom.delegate(apex, ns_names, parent_ds[apex])
    dom.publish([kdom])
    dom.add_nsec()
    dom.sign([kdom], inc, exp)
    zones[domain] = dom
    pubkeys[domain] = [kdom.dnskey.to_text()]

    files = {}
    for apex, z in zones.items():
        files[apex] = apex + "zone"
        z.to_file(os.path.join(zdir, files[apex]))

    ds = kdom.ds(domain)
    with open(os.path.join(out_dir, "registrar_ds.txt"), "w") as f:
        f.write(f"domain       {domain.rstrip('.')}\nkey tag      {ds.key_tag}\nalgorithm    {ds.algorithm}\n"
                f"digest type  {ds.digest_type}\ndigest       {ds.digest.hex().upper()}\n")
    write_expect(out_dir, domain, zones)
    plan = {"domain": domain, "built": now, "inception": inc, "expiration": exp,
            "domain_ds": ds.to_text(), "files": files, "keys": pubkeys, "meta": meta,
            "case_zone": {c.id: c.zone for c in cases}}
    with open(os.path.join(out_dir, "plan.json"), "w") as f:
        json.dump(plan, f, indent=1, sort_keys=True)
    return LabPlan.load(out_dir)


# ---------------------------------------------------------------- expect.json
def _rrset_entry(zone, name, rtype):
    rds = zone.get(name, rtype)
    sigs = zone.sigs(name, rtype)
    return {"name": name.to_text(), "type": T.to_text(rtype),
            "rdata": sorted(r.to_text() for r in rds),
            "sigs": sorted(s.to_text() for s in sigs) if sigs else []}


def expected_reply(zone, qname, qtype):
    """What a correct authority for zone must put in its reply: rcode, the
    RRsets (with their exact RRSIGs) that must be present, and denial types
    that must be absent."""
    q = N(qname)
    qt = T.from_text(qtype)
    exists = q in zone.z.nodes and not zone.is_glue(q)
    has_nsec = any(zone.get(n, T.NSEC) is not None for n in zone.names())
    has_nsec3 = zone.get(zone.origin, T.NSEC3PARAM) is not None
    exp = {"rcode": "NOERROR", "answer": [], "authority": [], "absent": []}
    if exists and zone.get(q, qt) is not None:
        exp["answer"].append(_rrset_entry(zone, q, qt))
        return exp
    soa = _rrset_entry(zone, zone.origin, T.SOA)
    exp["authority"].append(soa)
    denial = []
    if exists:   # NODATA
        if has_nsec and zone.get(q, T.NSEC) is not None:
            denial.append((q, T.NSEC))
        if has_nsec3:
            denial.append((nsec3_match_or_cover(zone, q), T.NSEC3))
    else:        # NXDOMAIN
        exp["rcode"] = "NXDOMAIN"
        wild = N("*", zone.origin)
        if has_nsec:
            for x in {covering_nsec(zone, q), covering_nsec(zone, wild)}:
                denial.append((x, T.NSEC))
        if has_nsec3:
            ce = zone.origin   # all nx names here are one label under the apex
            for x in {nsec3_match_or_cover(zone, ce), nsec3_match_or_cover(zone, q),
                      nsec3_match_or_cover(zone, wild)}:
                denial.append((x, T.NSEC3))
    for n, t in sorted(set(denial)):
        exp["authority"].append(_rrset_entry(zone, n, t))
    if not has_nsec:
        exp["absent"].append("NSEC")
    if not has_nsec3:
        exp["absent"].append("NSEC3")
    return exp


def ds_parent(zone):
    """Apex of the zone that holds the DS of a case zone."""
    return N(zone).parent().to_text()


def write_expect(out_dir, domain, all_zones):
    checks = []
    for c in make_cases(domain):
        z = all_zones[c.zone]
        for label, zone, qn, qt in (("www", z, "www." + c.zone, "A"), ("nx", z, "nx." + c.zone, "A"),
                                    ("dnskey", z, c.zone, "DNSKEY"),
                                    ("ds", all_zones[ds_parent(c.zone)], c.zone, "DS")):
            e = expected_reply(zone, qn, qt)
            e.update({"case": c.id, "check": label, "qname": qn, "qtype": qt})
            checks.append(e)
    with open(os.path.join(out_dir, "expect.json"), "w") as f:
        json.dump(checks, f, indent=1)


# ---------------------------------------------------------------- selfcheck
def _validate(zone, name, rtype, keyset, now):
    """True if the RRset validates with keyset (list of DNSKEY rdata)."""
    rds, sigs = zone.get(name, rtype), zone.sigs(name, rtype)
    if rds is None or sigs is None or not keyset:
        return False
    kr = dns.rdataset.from_rdata_list(TTL, keyset)
    try:
        dns.dnssec.validate((name, rds), (name, sigs), {zone.origin: kr}, now=now, policy=POLICY)
        return True
    except Exception:
        return False


def _published(zone):
    k = zone.get(zone.origin, T.DNSKEY)
    return list(k) if k else []


def _ds_matches(ds, dnskeys, owner):
    for k in dnskeys:
        if ds.digest_type == 2 and ds.algorithm == k.algorithm and ds.key_tag == dns.dnssec.key_id(k):
            if dns.dnssec.make_ds(owner, k, "SHA256", policy=POLICY).digest == ds.digest:
                return True
    return False


def _all_other_valid(zone, keys, now, skip=()):
    bad = []
    for n, r in zone.signable():
        if (n, r.rdtype) in skip:
            continue
        if not _validate(zone, n, r.rdtype, keys, now):
            bad.append(f"{n} {T.to_text(r.rdtype)}")
    return bad


def selfcheck(plan, now=None):
    """Check that every zone is correct or broken exactly as intended.
    Returns a list of (case, check, ok, detail)."""
    now = now if now is not None else plan.plan["built"] + 60
    out = []

    def rec(case, check, ok, detail=""):
        out.append((case, check, bool(ok), detail))

    domain = plan.plan["domain"]
    dom = plan.zones[domain]

    def parent_ds(apex):
        d = plan.zones[ds_parent(apex)].get(apex, T.DS)
        return list(d) if d else []

    # the chain starts at the DS of the domain, the one given to the registrar
    dom_keys = _published(dom)
    rec("domain", "registrar DS matches the domain's DNSKEY",
        _ds_matches(rd(T.DS, plan.plan["domain_ds"]), dom_keys, N(domain)))
    rec("domain", "all RRsets validate", not _all_other_valid(dom, dom_keys, now))
    rec("domain", "one key, algorithm 13", [k.algorithm for k in dom_keys] == [13])

    for c in make_cases(domain):
        z = plan.zone(c.id)
        apex = N(c.zone)
        www = N("www." + c.zone)
        pub = _published(z)
        ds = parent_ds(c.zone)
        cid = c.id

        if cid in ("L1", "L2", "L12", "L18", "L11", "L20", "L21", "L22", "L23", "L24", "L25"):
            bad = _all_other_valid(z, pub, now)
            rec(cid, "every RRset validates", not bad, ", ".join(bad))
            if cid != "L11":
                rec(cid, "parent DS matches DNSKEY", ds and all(_ds_matches(d, pub, apex) for d in ds))
            else:
                rec(cid, "no DS in the parent zone", not ds)
                up = plan.zones[ds_parent(c.zone)]
                rec(cid, "parent zone has no NSEC/NSEC3",
                    all(up.get(n, t) is None for n in up.names() for t in (T.NSEC, T.NSEC3)))
            if cid in NSEC3_ITERATIONS:
                p = z.get(apex, T.NSEC3PARAM)[0]
                rec(cid, "NSEC3PARAM iterations", p.iterations == NSEC3_ITERATIONS[cid], str(p.iterations))
                rec(cid, "NSEC3 only", all(z.get(n, T.NSEC) is None for n in z.names()))
                owners = {h for h, _ in nsec3_owners(z)}
                want = {dns.dnssec.nsec3_hash(n, None, p.iterations, 1) for n in z.auth_names()}
                rec(cid, "NSEC3 owners are the hashed names", owners == want)
            if cid in ("L18", "L20", "L21", "L22", "L23", "L24", "L25"):
                rec(cid, "query name does not exist", N(c.qname) not in z.z.nodes)
            if cid == "L12":
                rec(cid, "only algorithm 5", {k.algorithm for k in pub} == {5})
            if cid == "L2":
                rec(cid, "only algorithm 8", {k.algorithm for k in pub} == {8})
        elif cid == "L3":
            rec(cid, "no DNSSEC records", all(z.get(n, t) is None for n in z.names() for t in DNSSEC_TYPES))
            nsec = dom.get(apex, T.NSEC)
            rec(cid, "NSEC in the domain proves no DS",
                not ds and nsec is not None and T.DS not in _nsec_types(nsec[0])
                and _validate(dom, apex, T.NSEC, dom_keys, now))
        elif cid == "L4":
            rec(cid, "www A fails", not _validate(z, www, T.A, pub, now))
            sig = z.sigs(www, T.A)[0]
            b = bytearray(sig.signature)
            b[plan.plan["meta"]["L4"]["flip_index"]] ^= 1
            ok = _validate_with(z, www, T.A, [sig.replace(signature=bytes(b))], pub, now)
            rec(cid, "www A validates with the byte restored", ok)
            rec(cid, "everything else validates", not _all_other_valid(z, pub, now, {(www, T.A)}))
            rec(cid, "parent DS matches", all(_ds_matches(d, pub, apex) for d in ds))
        elif cid == "L5":
            rec(cid, "www A has no RRSIG", z.sigs(www, T.A) is None)
            rec(cid, "everything else validates", not _all_other_valid(z, pub, now, {(www, T.A)}))
            rec(cid, "parent DS matches", all(_ds_matches(d, pub, apex) for d in ds))
        elif cid in ("L6", "L7"):
            w = plan.plan["meta"][cid]["window"]
            rec(cid, "www A fails now", not _validate(z, www, T.A, pub, now))
            rec(cid, "www A validates inside its window", _validate(z, www, T.A, pub, (w[0] + w[1]) / 2))
            rec(cid, "everything else validates", not _all_other_valid(z, pub, now, {(www, T.A)}))
            rec(cid, "parent DS matches", all(_ds_matches(d, pub, apex) for d in ds))
        elif cid == "L8":
            rec(cid, "zone validates with its own key", not _all_other_valid(z, pub, now))
            rec(cid, "parent DS matches no DNSKEY", ds and not any(_ds_matches(d, pub, apex) for d in ds))
        elif cid == "L9":
            keys = plan.keys(c.zone)
            rec(cid, "no DNSKEY RRset", z.get(apex, T.DNSKEY) is None)
            rec(cid, "RRSIGs present and valid with the unpublished key",
                not _all_other_valid(z, keys, now))
            rec(cid, "parent DS matches the unpublished key", all(_ds_matches(d, keys, apex) for d in ds))
        elif cid == "L10":
            rec(cid, "no DNSSEC records", all(z.get(n, t) is None for n in z.names() for t in DNSSEC_TYPES))
            rec(cid, "parent has DS", bool(ds))
        elif cid == "L13":
            rec(cid, "DS, DNSKEY, RRSIG all algorithm 100",
                {d.algorithm for d in ds} == {100} and {k.algorithm for k in pub} == {100}
                and all(s.algorithm == 100 for n, r in z.signable() for s in (z.sigs(n, r.rdtype) or [])))
            rec(cid, "DS digest matches the DNSKEY", _ds_digest_ok(ds, pub, apex))
            rec(cid, "RRSIG key tags match", all(s.key_tag == dns.dnssec.key_id(pub[0])
                                                   for n, r in z.signable() for s in z.sigs(n, r.rdtype)))
            rec(cid, "dnspython cannot validate", not _validate(z, www, T.A, pub, now))
        elif cid == "L14":
            rec(cid, "zone validates", not _all_other_valid(z, pub, now))
            rec(cid, "DS digest type 100, key tag matches",
                ds and all(d.digest_type == 100 and d.key_tag == dns.dnssec.key_id(pub[0]) for d in ds))
        elif cid == "L15":
            rec(cid, "DS for alg 13 and alg 8", sorted(d.algorithm for d in ds) == [8, 13])
            rec(cid, "only the alg 8 key published", [k.algorithm for k in pub] == [8])
            rec(cid, "validates via alg 8", not _all_other_valid(z, pub, now)
                and any(_ds_matches(d, pub, apex) for d in ds))
        elif cid in ("L16", "L17"):
            m = plan.plan["meta"][cid]
            key = {(a, r): [k for k in pub if k.algorithm == a and k.flags == f]
                   for a in (8, 13) for r, f in (("ksk", 257), ("zsk", 256))}
            rec(cid, "one KSK and one ZSK per algorithm", len(pub) == 4 and all(len(v) == 1 for v in key.values()))
            rec(cid, "four different key tags", len({dns.dnssec.key_id(k) for k in pub}) == 4)
            rec(cid, "a matching DS for each KSK", sorted(d.algorithm for d in ds) == [8, 13]
                and all(_ds_matches(d, key[d.algorithm, "ksk"], apex) for d in ds))
            signers = {(int(s.algorithm), s.key_tag) for s in z.sigs(apex, T.DNSKEY)}
            want = {a: dns.dnssec.key_id(key[a, "zsk" if a == m["wrong_alg"] else "ksk"][0]) for a in (8, 13)}
            rec(cid, "DNSKEY signers as intended", signers == set(want.items()), str(sorted(signers)))
            good = [a for a in (8, 13) if _validate(z, apex, T.DNSKEY, key[a, "ksk"], now)]
            www8 = _validate(z, www, T.A, key[8, "zsk"], now)
            www13 = _validate(z, www, T.A, key[13, "zsk"], now)
            rest = {(www, T.A), (apex, T.DNSKEY)}
            rec(cid, "every other RRset validates with each ZSK alone", not any(
                _all_other_valid(z, key[a, "zsk"], now, rest) for a in (8, 13)))
            rec(cid, "validates from the DS via alg 8", 8 in good and www8)
            if cid == "L16":
                w = m["wrong_alg"]
                rec(cid, f"fault: no RRSIG over DNSKEY by the alg {w} KSK", good == [21 - w])
                rec(cid, f"the alg {w} RRSIG over DNSKEY is valid with the ZSK",
                    _validate(z, apex, T.DNSKEY, key[w, "zsk"], now))
                rec(cid, "www A validates with each ZSK", www8 and www13)
            else:
                rec(cid, "DNSKEY validates with each KSK", good == [8, 13])
                rec(cid, "fault: www A has an alg 8 RRSIG only", www8 and not www13
                    and [s.algorithm for s in z.sigs(www, T.A)] == [8])
        elif cid == "L19":
            rec(cid, "no NSEC/NSEC3", all(z.get(n, t) is None for n in z.names() for t in (T.NSEC, T.NSEC3)))
            rec(cid, "everything else validates", not _all_other_valid(z, pub, now))
            rec(cid, "parent DS matches", all(_ds_matches(d, pub, apex) for d in ds))
            rec(cid, "query name does not exist", N(c.qname) not in z.z.nodes)
    return out


def _nsec_types(nsec):
    types = set()
    for window, bitmap in nsec.windows:
        for i, byte in enumerate(bitmap):
            for bit in range(8):
                if byte & (0x80 >> bit):
                    types.add(window * 256 + i * 8 + bit)
    return types


def _validate_with(zone, name, rtype, sigs, keyset, now):
    rds = zone.get(name, rtype)
    sr = dns.rdataset.from_rdata_list(TTL, sigs)
    kr = dns.rdataset.from_rdata_list(TTL, keyset)
    try:
        dns.dnssec.validate((name, rds), (name, sr), {zone.origin: kr}, now=now, policy=POLICY)
        return True
    except Exception:
        return False


def _ds_digest_ok(ds, keys, owner):
    for d in ds:
        for k in keys:
            raw = owner.canonicalize().to_wire() + k.to_wire()
            if hashlib.sha256(raw).digest() == d.digest:
                return True
    return False


def selfcheck_ok(results):
    return all(ok for _, _, ok, _ in results)
