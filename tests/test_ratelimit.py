"""RateLimiter with a fake clock, plus the rules around it (no network)."""
import json

import pytest

from dnssectest import openrun
from dnssectest.openrun import BudgetExceeded, OpenRun, QueryCounter, RateLimiter


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t

    def sleep(self, s):
        assert s >= 0
        self.t += s


def times(servers, **kw):
    c = Clock()
    rl = RateLimiter(10, 10, clock=c, sleep=c.sleep, **kw)
    out = []
    for s in servers:
        rl.wait(s)
        out.append((c.t, s))
    return out


def check(sent):
    ts = [t for t, _ in sent]
    for i, t in enumerate(ts):                      # any 1 second window
        assert sum(1 for u in ts[i:] if u < t + 1 - 1e-6) <= 10
    last = {}
    for t, s in sent:
        assert s not in last or t - last[s] >= 10 - 1e-6
        last[s] = t


def test_total_rate():
    sent = times([f"s{i}" for i in range(200)])
    check(sent)
    assert sent[-1][0] - sent[0][0] < 25            # and not needlessly slow


def test_per_server_gap():
    check(times(["a", "a", "b", "a", "b", "b"]))


def test_round_robin():
    check(times([f"s{i % 30}" for i in range(300)]))


def test_budget_is_hard_and_persistent(tmp_path):
    p = str(tmp_path / "n.json")
    q = QueryCounter(p, limit=3)
    for _ in range(3):
        q.add("run")
    with pytest.raises(BudgetExceeded):
        q.add("run")
    assert QueryCounter(p, limit=3).total == 3      # survives a new process


def test_load_resolvers(tmp_path):
    f = tmp_path / "list.txt"
    f.write_text("\n".join(["192.168.1.1", "10.0.0.1", "127.0.0.1", "8.8.8.8", "2001:4860::1",
                            "junk", "224.0.0.1"] + [f"9.1.{i}.1" for i in range(200)]))
    a = OpenRun.load_resolvers(str(f), 56, 4402)
    assert a == OpenRun.load_resolvers(str(f), 56, 4402)
    assert a[:6] == list(openrun.PUBLIC_SERVICES) and len(a) == len(set(a)) == 56
    assert all(x.startswith("9.1.") for x in a[6:])  # no private, no duplicate service


def test_should_stop_silent():
    silent = {f"s{i}": {"n": 5, "replies": 0} for i in range(26)}
    ok = {f"r{i}": {"n": 5, "replies": 1} for i in range(24)}
    assert openrun.too_silent({**silent, **ok}, list(silent) + list(ok), 5)
    one_less = dict(list(silent.items())[:25])
    ok["x"] = {"n": 5, "replies": 1}
    assert not openrun.too_silent({**one_less, **ok}, list(one_less) + list(ok), 5)


def test_plan_is_35_queries(monkeypatch, tmp_path):
    from dnssectest.cases import CASES
    run = OpenRun(counter=QueryCounter(str(tmp_path / "n.json")))
    monkeypatch.setattr(openrun, "RES", str(tmp_path))
    jobs = {}
    monkeypatch.setattr(run, "ask_all", lambda j, out, min_queries=0: jobs.update(j) or [])
    run.run(["9.9.9.9"], {c.id for c in CASES})
    plan = [(c.id, v.name) for c, v in jobs["9.9.9.9"]]
    assert len(plan) == len(set(plan)) == 35
    assert [c for c, v in plan if v == "V2"] == [f"L{n}" for n in (*range(4, 12), 19)]
    assert [c for c, v in plan if v == "V3"] == ["L1"]
    assert openrun.LIMIT == 22500


def test_alive_names(monkeypatch, tmp_path):
    run = OpenRun(["9.1.1.1", "9.1.1.2"], counter=QueryCounter(str(tmp_path / "n.json")))
    monkeypatch.setattr(openrun, "RES", str(tmp_path))
    asked = {}

    def ask_all(jobs, out, min_queries=0):
        for s, j in jobs.items():
            asked[s] = [c.qname for c, _ in j]
            run.stats[s] = {"n": 1, "replies": 1}
        return [{"server": s, "rcode": "NXDOMAIN" if s.endswith("2") else "REFUSED"} for s in jobs]
    monkeypatch.setattr(run, "ask_all", ask_all)
    dom = openrun.SETTINGS.domain
    assert run.check_alive() == ["9.1.1.1", "9.1.1.2"]          # any reply means alive
    assert asked == {"9.1.1.1": [f"r1.ok.{dom}"], "9.1.1.2": [f"r2.ok.{dom}"]}


def test_forwarders():
    dom = openrun.SETTINGS.domain
    line = "2026-12-17T00:00:00.000+00:00\t{}\tudp\t{}\tA\tNXDOMAIN\t300\t-\n"
    log = [line.format("9.1.1.1", f"r1.ok.{dom}"), line.format("9.7.7.7", f"R2.oK.{dom}"),
           line.format("9.7.7.8", f"r2.ok.{dom}"), line.format("9.1.1.3", f"www.ok.{dom}"),
           line.format("9.1.1.3", f"rx.ok.{dom}"), "junk\n"]
    t = openrun.forwarders(log, ["9.1.1.1", "9.1.1.2", "9.1.1.3"])
    assert [x["forwards"] for x in t] == [False, True, None]
    assert t[1]["sources"] == ["9.7.7.7", "9.7.7.8"]
