"""The public authoritative name server: serves the domain and every case zone
from one address, exactly as the zone files say (including RRSIGs in zones
without DNSKEY or NSEC, which BIND and NSD drop).

usage: python3 -m dnssectest.authsrv BUILD_DIR [ADDR] [PORT] [--log FILE]

Needs only this file, zonefile.py, plan.json and the zone files: no private
keys and no signing code. Authoritative only, no recursion, ANY refused, UDP
replies at most 1232 bytes, UDP rate limit per source address.
"""
import datetime
import os
import socket
import socketserver
import sys
import threading
import time
from collections import OrderedDict

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.opcode
import dns.rcode
import dns.rdataclass
import dns.rdatatype as T
import dns.rrset

from .zonefile import LabPlan, covering_nsec, nsec3_match_or_cover

IN = dns.rdataclass.IN
MAX_UDP = 1232
REFUSED_TYPES = (T.ANY, T.AXFR, T.IXFR, T.MAILA, T.MAILB)


class Authority:
    """Looks up the reply to one parsed query."""

    def __init__(self, zones):
        self.zones = zones                       # apex Name -> Zone

    @classmethod
    def from_build(cls, build_dir):
        plan = LabPlan.load(build_dir)
        return cls({z.origin: z for z in plan.zones.values()})

    # -- lookup helpers
    def best_zone(self, qname):
        best = None
        for apex in self.zones:
            if qname.is_subdomain(apex) and (best is None or len(apex) > len(best)):
                best = apex
        return self.zones.get(best) if best is not None else None

    @staticmethod
    def exists(zone, name):
        """Node exists, or is an empty non-terminal."""
        return name in zone.z.nodes or any(n.is_subdomain(name) and n != name for n in zone.z.nodes)

    @staticmethod
    def find_cut(zone, qname):
        best = None
        for c in zone.cuts():
            if qname.is_subdomain(c) and (best is None or len(c) > len(best)):
                best = c
        return best

    # -- answer
    def respond(self, query):
        r = dns.message.make_response(query)
        do = query.ednsflags & dns.flags.DO if query.edns >= 0 else 0
        if query.edns >= 0:
            r.use_edns(0, dns.flags.DO if do else 0, MAX_UDP)
        if query.edns > 0:
            r.set_rcode(dns.rcode.BADVERS)
            return r
        if query.opcode() != dns.opcode.QUERY or len(query.question) != 1:
            r.set_rcode(dns.rcode.NOTIMP)
            return r
        qq = query.question[0]
        qname, qtype = qq.name, qq.rdtype
        zone = self.best_zone(qname)
        if qq.rdclass != IN or zone is None or qtype in REFUSED_TYPES:
            r.set_rcode(dns.rcode.REFUSED)
            return r
        # DS lives on the parent side of a cut. For the domain itself the
        # parent is the TLD, not served here: NODATA from the domain's zone.
        if qtype == T.DS and qname == zone.origin:
            zone = self.best_zone(qname.parent()) or zone

        def add(section, name, rtype, sigs=True):
            rds = zone.get(name, rtype)
            if rds is None:
                return False
            rr = dns.rrset.RRset(name, IN, rtype)
            rr.update(rds)
            section.append(rr)
            if sigs and do:
                srds = zone.sigs(name, rtype)
                if srds is not None:
                    sr = dns.rrset.RRset(name, IN, T.RRSIG, rtype)
                    sr.update(srds)
                    section.append(sr)
            return True

        # referral below a cut (except a DS query at the cut itself)
        cut = self.find_cut(zone, qname)
        if cut is not None and not (qtype == T.DS and qname == cut):
            add(r.authority, cut, T.NS, sigs=False)
            if not add(r.authority, cut, T.DS) and do:
                add(r.authority, cut, T.NSEC)
            for ns in zone.get(cut, T.NS):
                add(r.additional, ns.target, T.A, sigs=False)
            return r

        r.flags |= dns.flags.AA
        has_nsec3 = zone.get(zone.origin, T.NSEC3PARAM) is not None
        if qname in zone.z.nodes and zone.get(qname, qtype) is not None:
            add(r.answer, qname, qtype)
            return r

        add(r.authority, zone.origin, T.SOA)
        denial = []
        if self.exists(zone, qname):                      # NODATA
            if zone.get(qname, T.NSEC) is not None:
                denial.append((qname, T.NSEC))
            elif has_nsec3:
                denial.append((nsec3_match_or_cover(zone, qname), T.NSEC3))
        else:                                             # NXDOMAIN
            r.set_rcode(dns.rcode.NXDOMAIN)
            ce = qname.parent()
            while not self.exists(zone, ce) and ce != zone.origin:
                ce = ce.parent()
            nc = dns.name.Name(qname.labels[-(len(ce) + 1):])
            wild = dns.name.Name((b"*",) + ce.labels)
            if any(zone.get(n, T.NSEC) is not None for n in zone.names()):
                denial += [(covering_nsec(zone, x), T.NSEC) for x in (qname, wild)]
            elif has_nsec3:
                denial += [(nsec3_match_or_cover(zone, x), T.NSEC3) for x in (ce, nc, wild)]
        if do:
            for n, t in dict.fromkeys(denial):
                if n is not None:
                    add(r.authority, n, t)
        return r


class SourceLimiter:
    """Token bucket per source address: `rate` replies per second, `burst` at
    once. Keeps at most max_sources addresses, so spoofed sources cannot fill
    the memory."""

    def __init__(self, rate=30, burst=60, max_sources=20000, clock=time.monotonic):
        self.rate, self.burst, self.max_sources, self.clock = rate, burst, max_sources, clock
        self.buckets = OrderedDict()

    def allow(self, src):
        now = self.clock()
        tokens, last = self.buckets.pop(src, (self.burst, now))
        tokens = min(self.burst, tokens + (now - last) * self.rate)
        ok = tokens >= 1
        self.buckets[src] = (tokens - 1 if ok else tokens, now)
        if len(self.buckets) > self.max_sources:
            self.buckets.popitem(last=False)
        return ok


class QueryLog:
    """One line per query: time, source, transport, name, type, rcode, bytes,
    note (tab separated). Stops at max_bytes so a flood cannot fill the disk."""

    def __init__(self, path=None, max_bytes=200_000_000):
        self.f = open(path, "a", buffering=1) if path else sys.stdout
        self.left = max_bytes - (os.path.getsize(path) if path else 0)
        self.lock = threading.Lock()

    def write(self, *fields):
        now = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds")
        line = "\t".join([now, *map(str, fields)]) + "\n"
        with self.lock:
            if self.left > 0:
                self.left -= len(line)
                self.f.write(line)
                self.f.flush()


class Responder:
    """Bytes in, bytes out: parsing, limits, truncation and the log."""

    def __init__(self, auth, limiter=None, log=None):
        self.auth = auth
        self.limiter = limiter or SourceLimiter()
        self.log = log

    def handle(self, data, src, udp):
        """The reply to send, or None. Never raises."""
        try:
            return self._handle(data, src, udp)
        except Exception as ex:
            print(f"dropped a query from {src}: {type(ex).__name__}", file=sys.stderr, flush=True)
            return None

    def _handle(self, data, src, udp):
        if len(data) < 12 or data[2] & 0x80:       # too short, or a reply: never answer it
            return None
        try:
            q = dns.message.from_wire(data)
        except Exception:
            return None
        if udp and not self.limiter.allow(src):
            r = dns.message.make_response(q)
            r.use_edns(False)
            r.flags |= dns.flags.TC                # empty: a real resolver retries over TCP
            out, note = r.to_wire(), "limited"
        else:
            r = self.auth.respond(q)
            out, note = self.render(r, q, udp)
        if self.log:
            qq = q.question[0] if q.question else None
            known = qq is not None                 # an RRset without records is false
            self.log.write(src, "udp" if udp else "tcp", qq.name if known else "-",
                           T.to_text(qq.rdtype) if known else "-", dns.rcode.to_text(r.rcode()), len(out), note)
        return out

    @staticmethod
    def render(resp, query, udp):
        limit = min(max(512, query.payload if query.edns >= 0 else 512), MAX_UDP) if udp else 65535
        try:
            return resp.to_wire(max_size=limit), "-"
        except dns.exception.TooBig:
            resp.answer, resp.authority, resp.additional = [], [], []
            resp.flags |= dns.flags.TC
            return resp.to_wire(max_size=limit), "truncated"


def recv_exact(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            return None
        data += chunk
    return data


class TcpServer(socketserver.ThreadingTCPServer):
    """At most max_conns connections; each one is closed after 5 idle seconds,
    20 seconds in total or 50 queries."""
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 64

    def __init__(self, addr, responder, max_conns=100):
        self.responder = responder
        self.slots = threading.BoundedSemaphore(max_conns)
        super().__init__(addr, TcpHandler)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def handle_error(self, request, client_address):
        pass                                        # timeouts and resets are normal


class TcpHandler(socketserver.BaseRequestHandler):
    def handle(self):
        end = time.monotonic() + 20
        for _ in range(50):
            left = end - time.monotonic()
            if left <= 0:
                return
            self.request.settimeout(min(5, left))
            hdr = recv_exact(self.request, 2)
            data = recv_exact(self.request, int.from_bytes(hdr, "big")) if hdr else None
            out = self.server.responder.handle(data, self.client_address[0], False) if data else None
            if not out:
                return
            self.request.sendall(len(out).to_bytes(2, "big") + out)


def serve_udp(sock, responder):
    """One thread, one packet at a time: a flood cannot create threads."""
    while True:
        try:
            data, peer = sock.recvfrom(4096)
            out = responder.handle(data, peer[0], True)
            if out:
                sock.sendto(out, peer)
        except OSError as ex:
            if sock.fileno() < 0:
                return
            print(f"udp: {ex!r}", file=sys.stderr, flush=True)


def start(responder, addr="0.0.0.0", port=53):
    """Bind UDP and TCP and serve in the background. Returns (udp socket, tcp server)."""
    us = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    us.bind((addr, port))
    ts = TcpServer((addr, us.getsockname()[1]), responder)
    threading.Thread(target=ts.serve_forever, daemon=True).start()
    threading.Thread(target=serve_udp, args=(us, responder), daemon=True).start()
    return us, ts


def main(argv):
    args = argv[1:]
    log = None
    if "--log" in args:
        i = args.index("--log")
        log = args[i + 1]
        del args[i:i + 2]
    auth = Authority.from_build(args[0])
    addr = args[1] if len(args) > 1 else "0.0.0.0"
    port = int(args[2]) if len(args) > 2 else 53
    start(Responder(auth, log=QueryLog(log)), addr, port)
    print(f"authsrv serving {len(auth.zones)} zones on {addr}:{port}", flush=True)
    threading.Event().wait()


if __name__ == "__main__":
    sys.exit(main(sys.argv))
