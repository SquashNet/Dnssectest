"""Open resolver runner (Part B). Runs in the tools container on the default
bridge network, never on dnslab.

python3 -m dnssectest.openrun qualify | alive | run
python3 -m dnssectest.openrun forwarders QUERYLOG

Every packet sent (first try, retry, TCP fallback) passes RateLimiter and
QueryCounter. A file results_v2/STOP stops everything. The resolvers are the
ones of the 12 December run (results/resolvers.txt, only read).
"""
import csv
import datetime
import ipaddress
import json
import os
import random
import sys
import threading
import time
from collections import Counter
from dataclasses import replace

from .cases import CASES, PUBLIC_SERVICES, V1, V2, V3, by_id, required_outcome
from .classify import outcome
from .config import EXP, RES, SETTINGS

REFS = ("1.1.1.1", "8.8.8.8", "9.9.9.9")
LIMIT = 22500
FIRST = 50
RESOLVERS = "results/resolvers.txt"          # 12 December sample, read only
COUNT_FILE = f"{RES}/outside_queries.json"
STOP_FILE = f"{RES}/STOP"


class BudgetExceeded(RuntimeError):
    pass


class Stopped(RuntimeError):
    pass


class RateLimiter:
    """wait(server) returns when a query may be sent. Slots are spaced evenly;
    margin covers thread wake up jitter so the real gaps stay within limits."""

    def __init__(self, total_qps=10, per_server_gap=10, margin=0.02,
                 clock=time.monotonic, sleep=time.sleep):
        self.step = (1 + margin) / total_qps
        self.gap = per_server_gap + margin * 5
        self.clock, self.sleep = clock, sleep
        self.next_total = float("-inf")
        self.last = {}
        self.lock = threading.Lock()

    def wait(self, server):
        while True:
            with self.lock:
                now = self.clock()
                ready = self.last.get(server, float("-inf")) + self.gap
                if ready <= now:
                    t = max(now, self.next_total)
                    self.next_total = t + self.step
                    self.last[server] = t
                    break
            self.sleep(ready - now)
        if t > now:
            self.sleep(t - now)


class QueryCounter:
    """Outside queries sent, per phase, kept on disk across processes."""

    def __init__(self, path=COUNT_FILE, limit=LIMIT):
        self.path, self.limit, self.lock = path, limit, threading.Lock()
        self.by_phase = Counter()
        if os.path.exists(path):
            with open(path) as f:
                self.by_phase.update(json.load(f))

    @property
    def total(self):
        return sum(self.by_phase.values())

    def add(self, phase, n=1):
        with self.lock:
            if self.total + n > self.limit:
                raise BudgetExceeded(f"{self.total} sent, limit {self.limit}")
            self.by_phase[phase] += n
            tmp = self.path + ".tmp"
            with open(tmp, "w") as f:
                json.dump(self.by_phase, f)
            os.replace(tmp, self.path)


def too_silent(stats, order, min_queries):
    """More than half of the first 50 resolvers gave no reply to anything.
    Only decided once each of them has had min_queries queries."""
    first = order[:FIRST]
    if any(stats.get(s, {"n": 0})["n"] < min_queries for s in first):
        return False
    return sum(1 for s in first if stats[s]["replies"] == 0) > len(first) / 2


class OpenRun:
    def __init__(self, resolvers=(), counter=None):
        from .probe import Prober            # needs dnspython (tools container)
        self.resolvers = list(resolvers)
        self.counter = counter or QueryCounter()
        self.limiter = RateLimiter(10, 10)
        self.phase = ""
        self.halt = None
        self.stats = {}
        self.lock = threading.Lock()
        self.prober = Prober(timeout=3.0, tries=2, gate=self.gate)

    def gate(self, server):
        if self.halt or os.path.exists(STOP_FILE):
            raise Stopped(self.halt or "STOP file")
        self.limiter.wait(server)
        if self.halt:
            raise Stopped(self.halt)
        self.counter.add(self.phase)

    @staticmethod
    def load_resolvers(path, n=300, seed=4402):
        """Six services plus a seeded sample of global IPv4 addresses."""
        pool = set()
        with open(path) as f:
            for line in f:
                try:
                    ip = ipaddress.IPv4Address(line.strip())
                except ValueError:
                    continue
                if ip.is_global and not ip.is_multicast:
                    pool.add(str(ip))
        pool -= set(PUBLIC_SERVICES)
        pool = sorted(pool, key=ipaddress.IPv4Address)
        return list(PUBLIC_SERVICES) + random.Random(seed).sample(pool, n - len(PUBLIC_SERVICES))

    def ask_all(self, jobs, out, min_queries=0):
        """jobs: {server: [(case, variant), ...]}. One thread per server, so
        servers interleave; the limiter sets the pace. Appends JSON lines."""
        order = list(jobs)
        rows, errors = [], []
        total, t0 = sum(map(len, jobs.values())), time.time()

        def worker(server):
            try:
                for case, var in jobs[server]:
                    obs = self.prober.observe(server, case.qname, case.qtype, var.do, var.cd)
                    row = {"phase": self.phase, "case": case.id, "variant": var.name,
                           "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds"),
                           **vars(obs), "outcome": outcome(obs).value}
                    with self.lock:
                        rows.append(row)
                        f.write(json.dumps(row) + "\n")
                        f.flush()
                        st = self.stats.setdefault(server, {"n": 0, "replies": 0})
                        st["n"] += 1
                        st["replies"] += bool(obs.rcode)
                        if len(rows) % 250 == 0:
                            print(f"{self.phase} {len(rows)}/{total} results, "
                                  f"{self.counter.total} outside queries so far, "
                                  f"{time.time() - t0:.0f} s", flush=True)
                        if min_queries and self.should_stop(order, min_queries):
                            self.halt = "more than half of the first 50 resolvers are silent"
            except (Stopped, BudgetExceeded) as ex:
                self.halt = self.halt or str(ex)
            except Exception as ex:                  # a tool bug: report it
                errors.append(f"{server}: {ex!r}")

        with open(out, "a") as f:
            threads = [threading.Thread(target=worker, args=(s,)) for s in order]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
        if errors:
            print(f"{len(errors)} worker errors, first: {errors[0]}", flush=True)
        if self.halt:
            raise Stopped(self.halt)
        return rows

    def should_stop(self, order, min_queries):
        return os.path.exists(STOP_FILE) or too_silent(self.stats, order, min_queries)

    # -- phases
    def qualify(self, refs=REFS):
        self.phase = "qualify"
        date = datetime.date.today().isoformat()
        jobs = {s: [(c, v) for c in CASES for v in (V2, V1)] for s in refs}
        rows = self.ask_all(jobs, f"{RES}/qualify_{date}.jsonl")
        table = decide(rows, refs)
        os.makedirs(EXP, exist_ok=True)
        with open(f"{EXP}/qualify.csv", "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(table[0]))
            w.writeheader()
            w.writerows(table)
        return table

    def check_alive(self):
        """One query per resolver (one retry), for r<number>.ok.<domain>, a name
        that does not exist: any reply means alive. The first 50 go first, so
        the silence rule can stop the run before the others are contacted."""
        self.phase = "alive"
        out = f"{RES}/alive_{datetime.date.today().isoformat()}.jsonl"
        asked = {s: alive_case(i) for i, s in enumerate(self.resolvers, 1)}
        live = []
        for part in (self.resolvers[:FIRST], self.resolvers[FIRST:]):
            rows = self.ask_all({s: [(asked[s], V1)] for s in part}, out)
            up = {r["server"] for r in rows if r["rcode"]}
            live += [s for s in part if s in up]
            print(f"alive: {len(up)} of {len(part)} replied", flush=True)
            if part == self.resolvers[:FIRST] and too_silent(self.stats, part, 1):
                raise Stopped("more than half of the first 50 resolvers are silent")
        with open(f"{RES}/live.txt", "w") as f:
            f.write("\n".join(live) + "\n")
        return live

    def run(self, live, kept):
        self.phase = "run"
        cases = [c for c in CASES if c.id in kept]
        plan = [(c, V1) for c in cases] + [(c, V2) for c in cases if c.kind == "broken"]
        plan += [(c, V3) for c in cases if c.id == "L1"]
        out = f"{RES}/open_{datetime.date.today().isoformat()}.jsonl"
        if os.path.exists(out):
            raise SystemExit(f"{out} exists; a second run would double the outside traffic")
        print(f"{len(live)} resolvers x {len(plan)} queries = {len(live) * len(plan)}", flush=True)
        return self.ask_all({s: list(plan) for s in live}, out, min_queries=5)


def alive_case(number):
    """The liveness query of resolver <number> (its line in the list)."""
    ok = by_id("L1")
    return replace(ok, id=f"R{number}", qname=f"r{number}.{ok.zone}", rcode="NXDOMAIN", addr="")


def forwarders(log_lines, resolvers, domain=SETTINGS.domain):
    """From the name server's query log: which addresses asked for
    r<number>.ok.<domain>, and whether the queried resolver is among them.
    [{number, server, sources, forwards}]; forwards is None if nobody asked."""
    suffix = f".ok.{domain}"
    seen = {}
    for line in log_lines:
        f = line.rstrip("\n").split("\t")
        if len(f) < 5:
            continue
        name = f[3].lower()
        head = name[:-len(suffix)] if name.endswith(suffix) else ""
        if head[:1] == "r" and head[1:].isdigit():
            seen.setdefault(int(head[1:]), set()).add(f[1])
    return [{"number": i, "server": s, "sources": sorted(seen.get(i, ())),
             "forwards": (s not in seen[i]) if i in seen else None}
            for i, s in enumerate(resolvers, 1)]


def decide(rows, refs=REFS):
    """Keep a name if a CD query returned data (zone live) and, where the
    required outcome is fixed, at least two references gave it."""
    idx = {(r["server"], r["case"], r["variant"]): r for r in rows}
    table = []
    for c in CASES:
        cd = [idx.get((s, c.id, "V2")) for s in refs]
        plain = [idx.get((s, c.id, "V1")) for s in refs]
        data = sum(1 for r in cd if r and r["rcode"] == c.rcode and (r["answers"] or c.rcode == "NXDOMAIN"))
        req = required_outcome(c, V1)
        fixed = bool(req.passing)
        good = sum(1 for r in plain if r and r["outcome"] in (req.passing or req.allowed))
        why = []
        if not data:
            why.append("no reference returned the data with CD set")
        if fixed and good < 2:
            why.append(f"only {good} of {len(refs)} references gave {'/'.join(c.required)}")
        row = {"id": c.id, "name": c.qname, "covers": c.build, "required": "/".join(c.required),
               "kept": "no" if why else "yes", "reason": "; ".join(why), "cd_data": data,
               "required_seen": good}
        for s, a, b in zip(refs, plain, cd):
            row[f"{s} CD clear"] = f"{a['rcode'] or 'no reply'} {a['outcome']}" if a else "missing"
            row[f"{s} CD set"] = f"{b['rcode'] or 'no reply'} {b['outcome']}" if b else "missing"
        table.append(row)
    return table


def read_lines(path):
    with open(path) as f:
        return [x.strip() for x in f if x.strip()]


def main(argv):
    cmd = argv[1] if len(argv) > 1 else ""
    try:
        os.makedirs(RES, exist_ok=True)
        if cmd == "forwarders":
            with open(argv[2], errors="replace") as f:
                table = forwarders(f, read_lines(RESOLVERS))
            with open(f"{RES}/forwarders.json", "w") as f:
                json.dump(table, f, indent=1)
            n = Counter(t["forwards"] for t in table)
            print(f"asked from the queried address: {n[False]}, from another address only: {n[True]}, "
                  f"not in the log: {n[None]}")
        elif cmd == "qualify":
            for r in OpenRun().qualify():
                print(r["id"], r["name"], "KEPT" if r["kept"] == "yes" else "DROPPED " + r["reason"])
        elif cmd == "alive":
            live = OpenRun(read_lines(RESOLVERS)).check_alive()
            print(f"{len(live)} live")
        elif cmd == "run":
            with open(f"{EXP}/qualify.csv", newline="") as f:
                kept = {r["id"] for r in csv.DictReader(f) if r["kept"] == "yes"}
            rows = OpenRun().run(read_lines(f"{RES}/live.txt"), kept)
            print(f"{len(rows)} rows")
        else:
            print(__doc__)
            return 2
    except Stopped as ex:
        print(f"STOPPED: {ex}")
        return 3
    finally:
        if cmd in ("qualify", "alive", "run"):
            c = QueryCounter()
            print(f"outside queries so far: {c.total} {dict(c.by_phase)}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
