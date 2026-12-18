"""Lab runner (host side, standard library only).

python3 -m dnssectest.labrun pilot            every column, L1 and L4, V1, then
                                              L15 to L17 on both Unbounds
python3 -m dnssectest.labrun full [--passes 2] [--columns a,b] [--out FILE]

Per cell: fresh resolver container (and a fresh .29 for dnsmasq), ready
check, one probe, one JSON line appended. Resumes: cells already in the
output file are skipped.
"""
import datetime
import json
import os
import sys
import time

from .cases import CASES, DOWNGRADE, VARIANTS
from .config import RES, writable
from .lab import FORWARDEE, NET, ROOT, UID, Lab, docker, resolver_configs

PROBE = "probe"
PROBE_IP = NET + "40"


def setup(lab, configs):
    lab.services[PROBE] = ("dt-tools", PROBE_IP, ["sleep", "infinity"], [], [(ROOT, "/work")])
    for name, c in configs.items():
        c.write()
        lab.services[name] = c.service()
    FORWARDEE.write()
    lab.services["fwd"] = FORWARDEE.service()
    lab.start(PROBE)


def probe(lab, server, case, variant, ready=15):
    args = ["exec", "-u", UID, "-e", "HOME=/tmp", "-w", "/work", lab.cname(PROBE),
            "python3", "-B", "-m", "dnssectest.probe", server, case.qname, case.qtype,
            "--do", "1" if variant.do else "0", "--cd", "1" if variant.cd else "0",
            "--ready", str(ready)]
    r = docker(*args, check=False, timeout=120)
    try:
        return json.loads(r.stdout.strip().splitlines()[-1])
    except (IndexError, ValueError):
        return {"server": server, "qname": case.qname, "rcode": "", "reason":
                f"probe error: {r.stderr.strip()[:200]}"}


def cell(lab, column, cfg, case, variant):
    if column == "dnsmasq":
        lab.fresh("fwd")
    lab.fresh(column)
    obs = probe(lab, cfg.ip, case, variant)
    return obs


def done_keys(out):
    keys = set()
    if os.path.exists(out):
        with open(out) as f:
            for line in f:
                try:
                    r = json.loads(line)
                    keys.add((r["pass"], r["column"], r["case"], r["variant"]))
                except (ValueError, KeyError):
                    pass
    return keys


def run_lab(configs, cases, variants, out, passes=2, lab=None, log=print):
    lab = lab or Lab()
    writable(out)
    setup(lab, configs)
    lab.check_network(configs)
    done = done_keys(out)
    total = passes * len(configs) * len(cases) * len(variants)
    n = len(done)
    t0 = time.time()
    with open(out, "a") as f:
        for p in range(1, passes + 1):
            for column, cfg in configs.items():
                for case in cases:
                    for v in variants:
                        if (p, column, case.id, v.name) in done:
                            continue
                        obs = cell(lab, column, cfg, case, v)
                        row = {"pass": p, "column": column, "case": case.id, "variant": v.name,
                               "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
                               **obs}
                        f.write(json.dumps(row) + "\n")
                        f.flush()
                        n += 1
                        if n % 25 == 0 or n <= 3:
                            rate = (time.time() - t0) / max(1, n - len(done))
                            log(f"{n}/{total} pass {p} {column} {case.id} {v.name}: "
                                f"{row.get('rcode') or 'NO REPLY'} ad={row.get('ad')} "
                                f"({rate:.1f} s/cell, ~{(total - n) * rate / 60:.0f} min left)")
            lab.check_network()
    for name in list(configs) + ["fwd"]:
        docker("rm", "-f", lab.cname(name), check=False)
    return out


def main(argv):
    args = argv[1:]
    mode = args[0] if args else "full"

    def opt(name, default):
        return args[args.index(name) + 1] if name in args else default

    configs = resolver_configs()
    cols = opt("--columns", None)
    if cols:
        configs = {k: v for k, v in configs.items() if k in cols.split(",")}
    date = datetime.date.today().isoformat()
    os.makedirs(os.path.join(ROOT, RES), exist_ok=True)
    if mode == "pilot":
        cases = [c for c in CASES if c.id in ("L1", "L4")]
        out = opt("--out", os.path.join(ROOT, RES, f"pilot_{date}.jsonl"))
        if os.path.exists(out) and "--keep" not in args:
            os.remove(writable(out))
        run_lab(configs, cases, VARIANTS[:1], out, passes=1)
        unbounds = {k: v for k, v in configs.items() if k.startswith("unbound")}
        if unbounds:
            run_lab(unbounds, [c for c in CASES if c.id in DOWNGRADE], VARIANTS[:1], out, passes=1)
    else:
        out = opt("--out", os.path.join(ROOT, RES, f"lab_{date}.jsonl"))
        run_lab(configs, CASES, VARIANTS, out, passes=int(opt("--passes", "2")))
    with open(out) as f:
        for line in f if mode == "pilot" else []:
            r = json.loads(line)
            print(f"{r['column']:13} {r['case']:4} {r['variant']} {r.get('rcode') or 'NO REPLY':9} "
                  f"ad={r.get('ad')} ede={r.get('ede')} {r.get('reason', '')}")
    print("written", out)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
