"""Query the name server directly (RD clear, DO set), over UDP and TCP, and
compare every reply with build_v2/expect.json. Runs in the tools container.

usage: python3 -m dnssectest.authcheck [SERVER] [--port N] [--build DIR]
                                       [--offline] [--json OUT]
SERVER defaults to ns_ip. Unless offline, also compares the DS in the TLD with
the key of the domain.
"""
import json
import os
import sys
import time

import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdata
import dns.rdataclass
import dns.rdatatype as T

from .config import BUILD_DIR, SETTINGS, writable

MAX_UDP = 1232


def canon(rtype, text):
    """Canonical wire form (RFC 4034 6.2), so name case does not matter."""
    return dns.rdata.from_text(dns.rdataclass.IN, rtype, text).to_digestable()


def ask(server, qname, qtype, tcp=False, port=53, do=True, flags_off=dns.flags.RD):
    q = dns.message.make_query(qname, qtype, want_dnssec=do, use_edns=0, payload=MAX_UDP)
    q.flags &= ~flags_off
    return (dns.query.tcp if tcp else dns.query.udp)(q, server, timeout=3, port=port)


def section_sets(section):
    """{(name, type): (set of rdata text, set of covering RRSIG text)}"""
    data, sigs = {}, {}
    for rrset in section:
        key = rrset.name.to_text().lower()
        if rrset.rdtype == T.RRSIG:
            for s in rrset:
                sigs.setdefault((key, T.to_text(s.type_covered)), set()).add(s.to_digestable())
        else:
            data.setdefault((key, T.to_text(rrset.rdtype)), set()).update(r.to_digestable() for r in rrset)
    return data, sigs


def gs_alg(gs):
    return [d[2] for d in gs]   # RRSIG wire: type covered (2 bytes), algorithm


def compare(exp, reply):
    diffs = []
    rc = dns.rcode.to_text(reply.rcode())
    if rc != exp["rcode"]:
        diffs.append(f"rcode {rc} != {exp['rcode']}")
    if not reply.flags & dns.flags.AA:
        diffs.append("AA not set")
    for sec_name, section in (("answer", reply.answer), ("authority", reply.authority)):
        data, sigs = section_sets(section)
        for want in exp[sec_name]:
            key = (want["name"].lower(), want["type"])
            got = data.get(key)
            if got is None:
                diffs.append(f"{sec_name}: missing {key[0]} {key[1]}")
                continue
            if got != {canon(want["type"], t) for t in want["rdata"]}:
                diffs.append(f"{sec_name}: {key[0]} {key[1]} rdata differs")
            gs = sigs.get(key, set())
            if gs != {canon("RRSIG", t) for t in want["sigs"]}:
                galg = sorted(gs_alg(gs))
                walg = sorted(int(s.split()[1]) for s in want["sigs"])
                diffs.append(f"{sec_name}: {key[0]} {key[1]} RRSIGs differ "
                             f"(served {len(gs)} alg {galg}, intended {len(want['sigs'])} alg {walg})")
        if sec_name == "authority":
            present = {t for (_, t) in data}
            for t in exp["absent"]:
                if t in present:
                    diffs.append(f"authority: {t} present but zone has none")
    return diffs


def check_case(e, server, port):
    """[(transport, diffs)] for one line of expect.json. A truncated UDP reply
    is right only if it is empty and the TCP reply is too big for UDP."""
    out = []
    tcp = udp = None
    try:
        tcp = ask(server, e["qname"], e["qtype"], True, port)
        out.append(("tcp", compare(e, tcp)))
    except Exception as ex:                        # timeout, network error
        out.append(("tcp", [f"no reply: {ex!r}"]))
    try:
        udp = ask(server, e["qname"], e["qtype"], False, port)
    except Exception as ex:
        return out + [("udp", [f"no reply: {ex!r}"])]
    if not udp.flags & dns.flags.TC:
        return out + [("udp", compare(e, udp))]
    diffs = []
    if udp.answer or udp.authority:
        diffs.append("truncated reply is not empty")
    if tcp is None or len(tcp.to_wire()) <= MAX_UDP:
        diffs.append("truncated although the reply fits")
    return out + [("udp", diffs)]


def server_checks(server, port, domain):
    """Rules of a public authoritative server: [(text, ok)]."""
    www = f"www.ok.{domain}"
    r = {"other": ask(server, "www.outside.invalid.", "A", port=port),
         "any": ask(server, www, "ANY", port=port), "rd": ask(server, www, "A", port=port, flags_off=0),
         "nodo": ask(server, www, "A", port=port, do=False), "ds": ask(server, domain, "DS", port=port)}
    refused = dns.rcode.REFUSED
    return [("name outside the domain is REFUSED", r["other"].rcode() == refused),
            ("ANY is REFUSED", r["any"].rcode() == refused and not r["any"].answer),
            ("no recursion offered (RA clear)", not any(x.flags & dns.flags.RA for x in r.values())),
            ("no RRSIG without DO", bool(r["nodo"].answer) and all(x.rdtype != T.RRSIG for x in r["nodo"].answer)),
            ("DS of the domain itself is NODATA", r["ds"].rcode() == 0 and not r["ds"].answer)]


def tld_ds(domain, via="1.1.1.1"):
    """DS texts for the domain as served by the TLD's own name servers."""
    tld = dns.name.from_text(domain).parent().to_text()
    ns = [r.target.to_text() for rr in dns.query.udp(dns.message.make_query(tld, "NS"), via, timeout=3).answer
          for r in rr if r.rdtype == T.NS]
    for name in sorted(ns):
        try:
            a = [r.address for rr in dns.query.udp(dns.message.make_query(name, "A"), via, timeout=3).answer
                 for r in rr if r.rdtype == T.A]
            reply = ask(a[0], domain, "DS")
            if reply.flags & dns.flags.TC:
                reply = ask(a[0], domain, "DS", True)
            return name, sorted(r.to_text() for rr in reply.answer for r in rr if r.rdtype == T.DS)
        except Exception:
            continue
    raise RuntimeError(f"no name server of {tld} replied")


def main(argv):
    args = argv[1:]

    def opt(name, default=None):
        if name not in args:
            return default
        i = args.index(name)
        v = args[i + 1]
        del args[i:i + 2]
        return v

    out, port = opt("--json"), int(opt("--port", "53"))
    build = opt("--build", BUILD_DIR)
    offline = "--offline" in args or SETTINGS.offline
    server = next((a for a in args if not a.startswith("--")), SETTINGS.ns_ip)
    with open(os.path.join(build, "expect.json")) as f:
        checks = json.load(f)
    with open(os.path.join(build, "plan.json")) as f:
        plan = json.load(f)
    results = []

    def rec(case, check, transport, diffs):
        results.append({"case": case, "check": check, "transport": transport, "server": server,
                        "ok": not diffs, "diffs": diffs})
        print(f"{'FAIL' if diffs else 'PASS'} {case:6} {check} {transport}"
              + (" :: " + "; ".join(diffs) if diffs else ""))

    for e in checks:
        for transport, diffs in check_case(e, server, port):
            rec(e["case"], f"{e['qname']} {e['qtype']}", transport, diffs)
        time.sleep(0.05)                            # stay under the server's rate limit
    try:
        for text, ok in server_checks(server, port, plan["domain"]):
            rec("server", text, "udp", [] if ok else ["wrong"])
    except Exception as ex:
        rec("server", "server rules", "udp", [f"no reply: {ex!r}"])
    if offline:
        print("SKIP   the DS in the TLD is not checked offline")
    else:
        try:
            name, got = tld_ds(plan["domain"])
            want = dns.rdata.from_text(dns.rdataclass.IN, "DS", plan["domain_ds"]).to_text()
            rec("domain", f"DS in the TLD ({name}) matches the key", "udp",
                [] if got == [want] else [f"TLD has {got or 'no DS'}, the key needs {want}"])
        except Exception as ex:
            rec("domain", "DS in the TLD", "udp", [f"{ex!r}"])
    fails = sum(not r["ok"] for r in results)
    for t in ("udp", "tcp"):
        rs = [r for r in results if r["transport"] == t and r["case"].startswith("L")]
        print(f"{t}: {sum(r['ok'] for r in rs)} of {len(rs)} case checks pass, {len({r['case'] for r in rs})} cases")
    print(f"authcheck {server}: {len(results) - fails} PASS, {fails} FAIL")
    if out:
        with open(writable(out), "w") as f:
            json.dump(results, f, indent=1)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
