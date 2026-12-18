"""Prober (design section 5). Runs in the tools container.

usage: python3 -m dnssectest.probe SERVER QNAME [QTYPE] [--do 0|1] [--cd 0|1]
                                   [--ready SECONDS]
Prints one JSON line (an Observation). With --ready, first polls the server
with version.bind CH TXT; any reply means ready; if none within SECONDS the
observation is NO_REPLY with reason "not ready".
"""
import json
import socket
import sys
import time
from dataclasses import asdict, dataclass, field

import dns.edns
import dns.exception
import dns.flags
import dns.message
import dns.query
import dns.rcode
import dns.rdataclass
import dns.rdatatype as T


@dataclass
class Observation:
    server: str
    qname: str
    qtype: str
    do: bool
    cd: bool
    rcode: str = ""            # "" means no reply
    ad: bool = False
    has_rrsig: bool = False    # RRSIG in the answer section
    answers: list = field(default_factory=list)
    ede: list = field(default_factory=list)       # [[code, text], ...]
    elapsed_ms: int = 0
    tries: int = 0
    tcp: bool = False
    reason: str = ""


def parse_reply(msg):
    """The fields the classifier needs, from a dns.message.Message."""
    answers = []
    has_rrsig = False
    for rrset in msg.answer:
        if rrset.rdtype == T.RRSIG:
            has_rrsig = True
        elif rrset.rdtype in (T.A, T.AAAA, T.CNAME):
            answers += [r.to_text() for r in rrset]
    ede = []
    for opt in msg.options:
        if isinstance(opt, dns.edns.EDEOption):
            ede.append([int(opt.code), opt.text or ""])
    return {"rcode": dns.rcode.to_text(msg.rcode()), "ad": bool(msg.flags & dns.flags.AD),
            "has_rrsig": has_rrsig, "answers": sorted(answers), "ede": ede}


class Prober:
    def __init__(self, timeout=3.0, tries=2, port=53, gate=None):
        """gate(server) is called before every packet or connection sent."""
        self.timeout, self.tries, self.port = timeout, tries, port
        self.gate = gate or (lambda server: None)

    def make_query(self, qname, qtype="A", do=True, cd=False):
        """EDNS0 always present (V3 = EDNS without DO); RD set."""
        q = dns.message.make_query(qname, qtype, use_edns=0, payload=1232, want_dnssec=do)
        if cd:
            q.flags |= dns.flags.CD
        return q

    def send(self, server, msg):
        """UDP up to `tries` times; TCP if truncated. Returns (reply, tries, tcp)."""
        for i in range(1, self.tries + 1):
            self.gate(server)
            try:
                r = dns.query.udp(msg, server, timeout=self.timeout, port=self.port,
                                  ignore_unexpected=True)
            except (dns.exception.Timeout, OSError):
                continue
            if r.flags & dns.flags.TC:
                self.gate(server)
                try:
                    return dns.query.tcp(msg, server, timeout=self.timeout, port=self.port), i, True
                except (dns.exception.Timeout, OSError, EOFError):
                    return None, i, True
            return r, i, False
        return None, self.tries, False

    def observe(self, server, qname, qtype="A", do=True, cd=False):
        obs = Observation(server, qname, qtype, do, cd)
        t0 = time.monotonic()
        try:
            reply, obs.tries, obs.tcp = self.send(server, self.make_query(qname, qtype, do, cd))
        except dns.exception.DNSException as ex:     # a reply that does not parse
            obs.rcode, obs.tries, obs.reason = "MALFORMED", 1, type(ex).__name__
            obs.elapsed_ms = int((time.monotonic() - t0) * 1000)
            return obs
        obs.elapsed_ms = int((time.monotonic() - t0) * 1000)
        if reply is None:
            obs.reason = "no reply"
            return obs
        for k, v in parse_reply(reply).items():
            setattr(obs, k, v)
        return obs

    def ready(self, server, limit=15.0):
        end = time.monotonic() + limit
        q = dns.message.make_query("version.bind", "TXT", rdclass=dns.rdataclass.CH)
        while time.monotonic() < end:
            try:
                dns.query.udp(q, server, timeout=0.5, port=self.port, ignore_unexpected=True)
                return True
            except (dns.exception.Timeout, OSError):
                time.sleep(0.2)
        return False


def main(argv):
    args = argv[1:]

    def opt(name, default):
        if name in args:
            i = args.index(name)
            v = args[i + 1]
            del args[i:i + 2]
            return v
        return default

    do = opt("--do", "1") == "1"
    cd = opt("--cd", "0") == "1"
    ready = float(opt("--ready", "0"))
    server, qname = args[0], args[1]
    qtype = args[2] if len(args) > 2 else "A"
    p = Prober()
    if ready and not p.ready(server, ready):
        obs = Observation(server, qname, qtype, do, cd, reason="not ready")
    else:
        obs = p.observe(server, qname, qtype, do, cd)
    print(json.dumps(asdict(obs)), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
