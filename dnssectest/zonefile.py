"""Zones as data: the Zone class, the plan of a build, and the NSEC/NSEC3
lookups. No key handling here, so the public name server (authsrv.py) can run
with only this module, plan.json and the zone files.
"""
import json
import os

import dns.dnssec
import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdatatype as T
import dns.zone

TTL = 300
IN = dns.rdataclass.IN
N = dns.name.from_text


def rd(rtype, text, origin=None):
    return dns.rdata.from_text(IN, rtype, text, origin=origin)


class Zone:
    def __init__(self, origin):
        self.origin = N(origin) if isinstance(origin, str) else origin
        self.z = dns.zone.Zone(self.origin, relativize=False)

    # -- data
    def add(self, name, rtype, text, ttl=TTL):
        name = N(name) if isinstance(name, str) else name
        rtype = T.from_text(rtype) if isinstance(rtype, str) else rtype
        self.add_rdata(name, rd(rtype, text), ttl)

    def add_rdata(self, name, rdata, ttl=TTL):
        name = N(name) if isinstance(name, str) else name
        covers = rdata.covers()
        rds = self.z.find_rdataset(name, rdata.rdtype, covers, create=True)
        rds.update_ttl(ttl)
        rds.add(rdata)

    def get(self, name, rtype, covers=T.NONE):
        name = N(name) if isinstance(name, str) else name
        return self.z.get_rdataset(name, rtype, covers)

    def sigs(self, name, rtype):
        return self.get(name, T.RRSIG, rtype)

    def remove(self, name, rtype, covers=T.NONE):
        name = N(name) if isinstance(name, str) else name
        if self.z.get_rdataset(name, rtype, covers) is not None:
            self.z.delete_rdataset(name, rtype, covers)

    def delegate(self, child, ns_names, ds=()):
        child = N(child) if isinstance(child, str) else child
        for ns in ns_names:
            self.add(child, T.NS, ns)
        for d in ds:
            self.add_rdata(child, d)

    def publish(self, keys):
        for k in keys:
            self.add_rdata(self.origin, k.dnskey)

    # -- structure
    def names(self):
        return sorted(self.z.nodes.keys())

    def cuts(self):
        return {n for n in self.names()
                if n != self.origin and self.z.get_rdataset(n, T.NS) is not None}

    def is_glue(self, name):
        return any(name != c and name.is_subdomain(c) for c in self.cuts())

    def auth_names(self):
        return [n for n in self.names() if not self.is_glue(n)
                and not self._is_nsec3_owner(n)]

    def _is_nsec3_owner(self, n):
        node = self.z.nodes.get(n)
        return node is not None and all(r.rdtype in (T.NSEC3, T.RRSIG) for r in node.rdatasets) \
            and any(r.rdtype == T.NSEC3 for r in node.rdatasets)

    def types_at(self, name):
        node = self.z.nodes.get(name)
        return sorted({r.rdtype for r in node.rdatasets if r.rdtype != T.RRSIG}) if node else []

    # -- denial
    def add_nsec(self):
        names = self.auth_names()
        cuts = self.cuts()
        for i, n in enumerate(names):
            nxt = names[(i + 1) % len(names)]
            types = set(self.types_at(n))
            if n in cuts:
                types &= {T.NS, T.DS}
                types |= {T.NSEC, T.RRSIG} if T.DS in types else {T.NSEC}
            else:
                types |= {T.NSEC, T.RRSIG}
            text = nxt.to_text() + " " + " ".join(sorted(T.to_text(t) for t in types))
            self.add_rdata(n, rd(T.NSEC, text), ttl=self.neg_ttl())

    def add_nsec3(self, iterations, salt=None):
        self.add(self.origin, T.NSEC3PARAM, f"1 0 {iterations} -", ttl=0)
        names = self.auth_names()
        hashed = sorted((dns.dnssec.nsec3_hash(n, salt, iterations, 1), n) for n in names)
        for i, (h, n) in enumerate(hashed):
            nxt = hashed[(i + 1) % len(hashed)][0]
            types = set(self.types_at(n)) | {T.RRSIG}
            text = f"1 0 {iterations} - {nxt} " + " ".join(sorted(T.to_text(t) for t in types))
            self.add_rdata(N(h, self.origin), rd(T.NSEC3, text), ttl=self.neg_ttl())

    def neg_ttl(self):
        soa = self.get(self.origin, T.SOA)
        return min(soa.ttl, soa[0].minimum) if soa else 300

    # -- signing
    def signable(self):
        """(name, rdataset) pairs that carry RRSIGs: authoritative data, and
        only DS and NSEC at delegation points."""
        cuts = self.cuts()
        out = []
        for n in self.names():
            if self.is_glue(n):
                continue
            for r in self.z.nodes[n].rdatasets:
                if r.rdtype == T.RRSIG:
                    continue
                if n in cuts and r.rdtype not in (T.DS, T.NSEC):
                    continue
                out.append((n, r))
        return out

    def sign(self, keys, inception, expiration, which=None, window=None):
        """Sign every signable RRset. which(name, rdtype) may return the keys
        to use for that RRset; window(name, rdtype) may return (inc, exp)."""
        for n, r in self.signable():
            use = (which(n, r.rdtype) if which else None)
            use = keys if use is None else use
            inc, exp = (window(n, r.rdtype) if window else None) or (inception, expiration)
            for k in use:
                self.add_rdata(n, k.sign(n, r, self.origin, inc, exp), ttl=r.ttl)

    def mutate(self, fn, *args):
        fn(self, *args)

    def to_file(self, path):
        with open(path, "w") as f:
            self.z.to_file(f, sorted=True, relativize=False)


# ---------------------------------------------------------------- denial lookups
def covering_nsec(zone, q):
    names = [n for n in zone.names() if zone.get(n, T.NSEC) is not None]
    for n in names:
        nxt = zone.get(n, T.NSEC)[0].next
        if (n < q < nxt) or (nxt <= n and (q > n or q < nxt)):
            return n
    return None


def nsec3_owners(zone):
    out = []
    for n in zone.names():
        if zone.get(n, T.NSEC3) is not None:
            out.append((n.labels[0].decode().upper(), n))
    return sorted(out)


def nsec3_match_or_cover(zone, q):
    rr = zone.get(zone.origin, T.NSEC3PARAM)[0]
    h = dns.dnssec.nsec3_hash(q, None, rr.iterations, 1)
    owners = nsec3_owners(zone)
    for i, (oh, n) in enumerate(owners):
        nh = owners[(i + 1) % len(owners)][0]
        if oh == h:
            return n
        if (oh < h < nh) or (nh <= oh and (h > oh or h < nh)):
            return n
    return None


# ---------------------------------------------------------------- plan
class LabPlan:
    def __init__(self, out_dir, plan, zones):
        self.out_dir, self.plan, self.zones = out_dir, plan, zones

    @classmethod
    def load(cls, out_dir):
        with open(os.path.join(out_dir, "plan.json")) as f:
            plan = json.load(f)
        zones = {}
        for apex, fn in plan["files"].items():
            z = Zone(apex)
            z.z = dns.zone.from_file(os.path.join(out_dir, "zones", fn), origin=N(apex),
                                     relativize=False, check_origin=True)
            zones[apex] = z
        return cls(out_dir, plan, zones)

    def keys(self, apex):
        return [rd(T.DNSKEY, t) for t in self.plan["keys"].get(apex, [])]

    def zone(self, case_id):
        return self.zones[self.plan["case_zone"][case_id]]
