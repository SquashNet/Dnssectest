"""Report writer (design section 5). Standard library only.

python3 -m dnssectest.report [results_v2/lab_DATE.jsonl] [--open results_v2/open_DATE.jsonl]
                             [--out results_export_v2]
Writes lab_matrix.csv/.md, ede_table.csv/.md, downgrade_scores.csv,
unstable_cells.csv, findings.md and, with open resolver results,
open_summary.csv and open_matrix.csv. Sampled resolvers appear as numbers
(their line in the list), never as addresses. The folders of the 12 December
run are refused. Findings only restate what the cells show.
"""
import csv
import glob
import json
import os
import sys
from collections import Counter, defaultdict

from .cases import CASES, DOWNGRADE, NSEC3_ITERATIONS, PUBLIC_SERVICES, VARIANTS, by_id
from .classify import outcome, problems, profile, scores, verdict
from .config import EXP, RES, writable

RESOLVERS = "results/resolvers.txt"          # 12 December sample, read only
V1_LAB = "results/lab_2026-12-12.jsonl"      # 12 December lab run, read only

COLUMNS = ("bind", "unbound", "unbound-hard", "knot", "pdns", "dnsmasq")
SHORT = {"PASS": "", "ALLOWED": " (allowed)", "FAIL": " FAIL"}


def load(path):
    with open(path) as f:
        return [json.loads(l) for l in f if l.strip()]


def classify_rows(rows):
    vmap = {v.name: v for v in VARIANTS}
    out = []
    for r in rows:
        case, var = by_id(r["case"]), vmap[r["variant"]]
        oc = outcome(r).value
        out.append({**r, "outcome": oc, "verdict": verdict(case, var, oc, r),
                    "problems": problems(case, var, r),
                    "ede_codes": [e[0] for e in r.get("ede") or []]})
    return out


def cell_text(r):
    if r is None:
        return "missing"
    t = r["outcome"].replace("NO_REPLY", "NO REPLY")
    if r["ede_codes"]:
        t += " ede" + ",".join(str(c) for c in r["ede_codes"])
    t += SHORT[r["verdict"]]
    if r["problems"]:
        t += " [" + "; ".join(r["problems"]) + "]"
    return t


def index(rows, pass_no=1):
    return {(r["column"], r["case"], r["variant"]): r for r in rows if r["pass"] == pass_no}


def columns_in(rows):
    present = {r["column"] for r in rows}
    return [c for c in COLUMNS if c in present] + sorted(present - set(COLUMNS))


def matrix(rows, out_dir):
    cols = columns_in(rows)
    idx = index(rows)
    with open(os.path.join(out_dir, "lab_matrix.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["case", "zone", "variant", "required"] + cols)
        for c in CASES:
            for v in VARIANTS:
                w.writerow([c.id, c.zone, v.name, "/".join(c.required) if v.name == "V1" else ""]
                           + [cell_text(idx.get((col, c.id, v.name))) for col in cols])
    lines = ["# Lab matrix (pass 1)", "",
             "Cell: outcome, EDE codes, then (allowed) or FAIL against the RFC required "
             "outcome; no mark means PASS. Problems in brackets. V1 DO set CD clear; "
             "V2 DO and CD set; V3 EDNS without DO.", ""]
    for v in VARIANTS:
        lines += [f"## {v.name}", "", "| case | zone | " + " | ".join(cols) + " |",
                  "|---|---|" + "---|" * len(cols)]
        for c in CASES:
            lines.append(f"| {c.id} | {c.zone} | " + " | ".join(
                cell_text(idx.get((col, c.id, v.name))) for col in cols) + " |")
        lines.append("")
    with open(os.path.join(out_dir, "lab_matrix.md"), "w") as f:
        f.write("\n".join(lines))


def ede_table(rows, out_dir):
    cols = columns_in(rows)
    idx = index(rows)
    with open(os.path.join(out_dir, "ede_table.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["case", "design_ede"] + cols)
        for c in CASES:
            w.writerow([c.id, ",".join(map(str, c.ede))] + [
                ",".join(map(str, (idx.get((col, c.id, "V1")) or {}).get("ede_codes", []))) or "-"
                for col in cols])
    lines = ["# EDE codes returned in V1 (pass 1)", "", "| case | design | " + " | ".join(cols) + " |",
             "|---|---|" + "---|" * len(cols)]
    for c in CASES:
        lines.append(f"| {c.id} | {','.join(map(str, c.ede)) or '-'} | " + " | ".join(
            ",".join(map(str, (idx.get((col, c.id, 'V1')) or {}).get("ede_codes", []))) or "-"
            for col in cols) + " |")
    with open(os.path.join(out_dir, "ede_table.md"), "w") as f:
        f.write("\n".join(lines) + "\n")


def unstable(rows, out_dir):
    p1, p2 = index(rows, 1), index(rows, 2)
    diffs = []
    for k in sorted(set(p1) & set(p2)):
        a, b = p1[k], p2[k]
        if (a["outcome"], a["ede_codes"], a["problems"]) != (b["outcome"], b["ede_codes"], b["problems"]):
            diffs.append(list(k) + [cell_text(a), cell_text(b)])
    with open(os.path.join(out_dir, "unstable_cells.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["column", "case", "variant", "pass1", "pass2"])
        w.writerows(diffs)
    return diffs


def downgrade_scores(rows, out_dir):
    """L15 to L17 in V1 against both expectations: RFC 6840 5.11 (SECURE) and
    the slides' prevention (SERVFAIL)."""
    idx = index(rows)
    with open(os.path.join(out_dir, "downgrade_scores.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["case", "zone", "how it is built", "column", "outcome V1",
                    "RFC expects", "RFC score", "slides expect", "slides score"])
        for cid in DOWNGRADE:
            c = by_id(cid)
            for col in columns_in(rows):
                r = idx.get((col, cid, "V1"))
                if r:
                    sc = scores(c, r["outcome"])
                    w.writerow([cid, c.zone, c.build, col, r["outcome"], c.rfc, sc["rfc"], c.slides, sc["slides"]])


def findings(rows, diffs, out_dir, cmp=None):
    cols = columns_in(rows)
    idx = index(rows)
    L = ["# Findings from the lab matrix", "",
         "Each line restates cells of lab_matrix.md (pass 1).", ""]
    passes = sorted({r["pass"] for r in rows})
    L.append(f"Queries: {len(rows)} ({len(passes)} passes). Cells that differ between "
             f"passes: {len(diffs)}.")
    L.append("")
    L.append("## Verdicts per column (all variants)")
    for col in cols:
        cnt = Counter(r["verdict"] for k, r in idx.items() if k[0] == col)
        L.append(f"* {col}: {cnt['PASS']} PASS, {cnt['ALLOWED']} ALLOWED, {cnt['FAIL']} FAIL")
    L.append("")
    L.append("## FAIL cells")
    for col in cols:
        fails = [r for k, r in sorted(idx.items(), key=lambda kv: (int(kv[0][1][1:]), kv[0][2]))
                 if k[0] == col and r["verdict"] == "FAIL"]
        if not fails:
            L.append(f"* {col}: none")
            continue
        L.append(f"* {col}: " + "; ".join(f"{r['case']} {r['variant']} {cell_text(r)}" for r in fails))
    L.append("")

    def v1(col, cid):
        r = idx.get((col, cid, "V1"))
        return r["outcome"] if r else "missing"

    L.append("## Downgrade cases (V1)")
    L.append("RFC 6840 5.11 expects SECURE (any one valid path is enough); the slides' prevention expects SERVFAIL.")
    for cid in DOWNGRADE:
        L.append(f"* {cid} {by_id(cid).build}: " + ", ".join(f"{col} {v1(col, cid)}" for col in cols))
        for key, text in (("rfc", "as the RFC expects"), ("slides", "as the slides expect")):
            good = [col for col in cols if (col, cid, "V1") in idx
                    and scores(cid, v1(col, cid))[key] == "PASS"]
            L.append(f"  * {text}: " + (", ".join(good) or "none"))
    if "unbound" in cols and "unbound-hard" in cols:
        diff = [f"{cid} {v1('unbound', cid)} vs {v1('unbound-hard', cid)}" for cid in
                [c.id for c in CASES] if v1("unbound", cid) != v1("unbound-hard", cid)]
        L.append("* unbound default vs hardened, V1 outcomes that differ: " +
                 ("; ".join(diff) if diff else "none"))
    L.append("")
    L.append("## NSEC3 iterations (V1)")
    for col in cols:
        outs = [(it, v1(col, cid)) for cid, it in NSEC3_ITERATIONS.items()]
        secure = [it for it, o in outs if o == "SECURE"]
        L.append(f"* {col}: " + ", ".join(f"{it} {o}" for it, o in outs)
                 + (f" (highest SECURE: {max(secure)})" if secure else " (none SECURE)"))
    L.append("")
    L.append("## EDE")
    for col in cols:
        codes = Counter(c for k, r in idx.items() if k[0] == col and k[2] == "V1" for c in r["ede_codes"])
        L.append(f"* {col}: " + (", ".join(f"code {c} x{n}" for c, n in sorted(codes.items()))
                                 if codes else "no EDE in any V1 reply"))
    L.append("")
    L.append("## Protocol bits")
    for col in cols:
        p = [f"{r['case']} {r['variant']}: {'; '.join(r['problems'])}" for k, r in sorted(idx.items())
             if k[0] == col and r["problems"]]
        L.append(f"* {col}: " + ("; ".join(p) if p else "no wrong address, RCODE or RRSIG without DO"))
    if cmp is not None:
        n = Counter(r["status"] for r in cmp)
        L += ["", "## Compared with 12 December (compare_12dec.md)",
              f"* {n['same']} cells same, {n['changed']} changed, {n['not comparable']} not comparable (L15 to L17)."]
        L += [f"* {r['case']} {r['variant']} {r['column']}: {r['12dec']} then, {r['now']} now"
              for r in cmp if r["status"] == "changed"]
    with open(os.path.join(out_dir, "findings.md"), "w") as f:
        f.write("\n".join(L) + "\n")


def compare_v1(rows, out_dir, v1_path=V1_LAB):
    """Pass 1 of this run against pass 1 of 12 December, cell by cell (outcomes).
    L15 to L17 are different zones now, so they are marked not comparable."""
    if not os.path.exists(v1_path):
        return None
    old = index(classify_rows(load(v1_path)))
    new = index(rows)
    cols = columns_in(rows)
    out = []
    for c in CASES:
        for v in VARIANTS:
            for col in cols:
                a, b = old.get((col, c.id, v.name)), new.get((col, c.id, v.name))
                a_o = a["outcome"] if a else "missing"
                b_o = b["outcome"] if b else "missing"
                status = ("not comparable" if c.id in DOWNGRADE else
                          "same" if a_o == b_o else "changed")
                out.append({"case": c.id, "variant": v.name, "column": col,
                            "12dec": a_o, "now": b_o, "status": status})
    with open(os.path.join(out_dir, "compare_12dec.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["case", "variant", "column", "12dec", "now", "status"])
        w.writeheader()
        w.writerows(out)
    n = Counter(r["status"] for r in out)
    L = ["# Lab matrix compared with 12 December (pass 1, outcomes)", "",
         "12 December: private root and TLD `lab.` inside the lab, old L15 to L17. "
         "Now: the real root and .com, the new L15 to L17. "
         "L15, L16 and L17 are different tests now and are marked not comparable.", "",
         f"Cells: {len(out)}. Same: {n['same']}. Changed: {n['changed']}. "
         f"Not comparable: {n['not comparable']}.", "",
         "## Changed cells", ""]
    ch = [r for r in out if r["status"] == "changed"]
    if ch:
        L += ["| case | variant | column | 12 Dec | now |", "|---|---|---|---|---|"]
        L += [f"| {r['case']} | {r['variant']} | {r['column']} | {r['12dec']} | {r['now']} |" for r in ch]
    else:
        L.append("none")
    L += ["", "## Per column", "", "| column | same | changed | not comparable |", "|---|---|---|---|"]
    for col in cols:
        k = Counter(r["status"] for r in out if r["column"] == col)
        L.append(f"| {col} | {k['same']} | {k['changed']} | {k['not comparable']} |")
    with open(os.path.join(out_dir, "compare_12dec.md"), "w") as f:
        f.write("\n".join(L) + "\n")
    return out


# ---------------------------------------------------------------- Part B
SERVICE_NAMES = dict(zip(PUBLIC_SERVICES, ("Google", "Cloudflare", "Quad9", "OpenDNS",
                                           "AdGuard", "Yandex")))
PROFILES = ("validating", "partial", "not validating", "unsafe", "no data")
OUTCOMES = ("SECURE", "INSECURE", "SERVFAIL", "OTHER", "NO_REPLY")


def public_name(server, listed):
    """Services by address; a sampled resolver as r<line in the list>."""
    if server in PUBLIC_SERVICES:
        return server
    return f"r{listed.index(server) + 1}" if server in listed else "r?"


def open_summary(rows, out_dir, listed=()):
    """One line per resolver. Returns {server: summary dict}; the written
    table has numbers in place of the addresses of sampled resolvers."""
    by = defaultdict(list)
    for r in rows:
        by[r["server"]].append(r)
    table = {}
    for server, rs in by.items():
        v1 = {r["case"]: r["outcome"] for r in rs if r["variant"] == "V1"}
        broken = [r for r in rs if by_id(r["case"]).kind == "broken"]
        n = Counter(v1.values())
        table[server] = {
            "server": server, "service": SERVICE_NAMES.get(server, ""), "profile": profile(rs),
            **{f"V1 {o}": n[o] for o in OUTCOMES},
            "L1": v1.get("L1", ""), "L4": v1.get("L4", ""), "L8": v1.get("L8", ""),
            "L15": v1.get("L15", ""), "L16": v1.get("L16", ""), "L17": v1.get("L17", ""),
            "broken names": sum(r["variant"] == "V1" for r in broken),
            "broken rejected V1": sum(r["variant"] == "V1" and r["outcome"] == "SERVFAIL" for r in broken),
            "broken answered V1": " ".join(r["case"] for r in broken if r["variant"] == "V1"
                                           and r["outcome"] in ("SECURE", "INSECURE")),
            "AD on broken": " ".join(f"{r['case']}/{r['variant']}" for r in broken
                                     if r["outcome"] == "SECURE"),
            "broken answered with CD": sum(r["variant"] == "V2" and r["outcome"] in ("SECURE", "INSECURE")
                                           for r in broken),
            "RRSIG without DO": next(("yes" if r.get("has_rrsig") else "no" for r in rs
                                      if r["variant"] == "V3" and r["rcode"]), ""),
            "AD without DO": next(("yes" if r.get("ad") else "no" for r in rs
                                   if r["variant"] == "V3" and r["rcode"]), ""),
            "gave EDE": "yes" if any(r["ede_codes"] for r in rs) else "no"}
    order = [s for s in PUBLIC_SERVICES if s in table] + sorted(
        set(table) - set(PUBLIC_SERVICES), key=lambda s: (listed.index(s) if s in listed else len(listed), s))
    table = {s: table[s] for s in order}
    with open(os.path.join(out_dir, "open_summary.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(next(iter(table.values()))))
        w.writeheader()
        w.writerows({**t, "server": public_name(s, list(listed))} for s, t in table.items())
    return table


def open_matrix(rows, out_dir):
    """Rows: kept names per variant. Columns: the six services, then counts
    over the sampled resolvers."""
    idx = {(r["server"], r["case"], r["variant"]): r for r in rows}
    services = [s for s in PUBLIC_SERVICES if any(k[0] == s for k in idx)]
    with open(os.path.join(out_dir, "open_matrix.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["id", "name", "covers", "variant", "required V1"]
                   + [f"{SERVICE_NAMES[s]} {s}" for s in services]
                   + [f"sampled {x}" for x in OUTCOMES + ("PASS", "ALLOWED", "FAIL")])
        for v in VARIANTS:
            for c in CASES:
                rs = [r for (s, i, vn), r in idx.items() if i == c.id and vn == v.name]
                if not rs:
                    continue
                sampled = [r for r in rs if r["server"] not in PUBLIC_SERVICES]
                o, d = Counter(r["outcome"] for r in sampled), Counter(r["verdict"] for r in sampled)
                w.writerow([c.id, c.qname, c.build, v.name, "/".join(c.required)]
                           + [cell_text(idx.get((s, c.id, v.name))) for s in services]
                           + [o[x] for x in OUTCOMES] + [d[x] for x in ("PASS", "ALLOWED", "FAIL")])


def _count_lines(path):
    if not os.path.exists(path):
        return "unknown"
    with open(path) as f:
        return sum(1 for x in f if x.strip())


def open_findings(rows, table, out_dir):
    v1 = defaultdict(dict)
    for r in rows:
        if r["variant"] == "V1":
            v1[r["case"]][r["server"]] = r["outcome"]
    sampled = [t for s, t in table.items() if s not in PUBLIC_SERVICES]
    L = ["", "# Findings from the open resolvers (Part B)", "",
         "A result describes the service at that address. It may forward to another resolver.", "",
         f"Listed: {_count_lines(RESOLVERS)}. Live: {_count_lines(f'{RES}/live.txt')}. "
         f"Tested: {len(table)} ({len(table) - len(sampled)} services, {len(sampled)} sampled). "
         f"Test queries answered or timed out: {len(rows)}.", "", "## Profiles"]
    n = Counter(t["profile"] for t in sampled)
    L.append("* sampled resolvers: " + ", ".join(f"{p} {n[p]}" for p in PROFILES))
    L += [f"* {t['service']} {s}: {t['profile']}" + (f", AD on {t['AD on broken']}" if t["AD on broken"] else "")
          for s, t in table.items() if s in PUBLIC_SERVICES]
    nv = [t for t in sampled if t["profile"] == "not validating"]
    L.append(f"* of the {len(nv)} sampled not validating, {sum(t['L1'] == 'SECURE' for t in nv)} set AD on "
             f"L1 and still answered L4 or L8 (without AD); {sum(t['L1'] == 'INSECURE' for t in nv)} "
             "did not set AD on L1")
    part = [t for t in sampled if t["profile"] == "partial"]
    L.append("* sampled partial, by outcome of L1 / L4 / L8: " + ("; ".join(
        f"{a} / {b} / {c}: {k}" for (a, b, c), k in
        Counter((t["L1"], t["L4"], t["L8"]) for t in part).most_common()) or "none"))
    unsafe = [t for t in sampled if t["profile"] == "unsafe"]
    L.append("* sampled unsafe, AD seen on: " + ("; ".join(
        f"{a}: {k}" for a, k in Counter(t["AD on broken"] for t in unsafe).most_common()) or "none"))
    good = {t["server"] for t in table.values() if t["profile"] == "validating"}
    L += ["", f"## Broken names among the {len(good)} validating resolvers (V1)"]
    for c in CASES:
        if c.kind == "broken" and c.id in v1:
            k = Counter(o for s, o in v1[c.id].items() if s in good)
            L.append(f"* {c.id} {c.qname} ({c.build}): " + ", ".join(f"{o} {k[o]}" for o in OUTCOMES if k[o]))
    L += ["", "## Algorithms and NSEC3 iterations among the validating resolvers (V1)"]
    for c in CASES:
        if c.id in v1 and (c.kind == "choice" or c.id in ("L2", "L13", "L14", "L20")):
            k = Counter(o for s, o in v1[c.id].items() if s in good)
            L.append(f"* {c.id} {c.qname}: " + ", ".join(f"{o} {k[o]}" for o in OUTCOMES if k[o]))
    L += ["", "## Downgrade cases (V1): services, then validating sampled resolvers"]
    for cid in DOWNGRADE:
        if cid not in v1:
            continue
        sv = [f"{SERVICE_NAMES[s]} {v1[cid][s]}" for s in PUBLIC_SERVICES if s in v1[cid]]
        sc = [scores(cid, o) for s, o in v1[cid].items() if s in good and s not in PUBLIC_SERVICES]
        L.append(f"* {cid} {by_id(cid).build}: " + ", ".join(sv) + f"; of {len(sc)} validating sampled, "
                 f"{sum(x['rfc'] == 'PASS' for x in sc)} as the RFC expects (SECURE), "
                 f"{sum(x['slides'] == 'PASS' for x in sc)} as the slides expect (SERVFAIL)")
    usual = {}
    for cid in v1:
        k = Counter(tuple(r["answers"]) for r in rows if r["case"] == cid and r["answers"]
                    and r["outcome"] in ("SECURE", "INSECURE"))
        if k:
            usual[cid] = k.most_common(1)[0][0]
    odd = [r for r in rows if r["outcome"] in ("SECURE", "INSECURE") and r["answers"] and tuple(r["answers"]) != usual.get(r["case"])]
    L += ["", "## Other", "* Replies with an address that differs from the usual answer for the name "
          f"(counted above as answered): {len(odd)}, from {len({r['server'] for r in odd})} resolvers"
          + (" (" + ", ".join(f"{r['case']} {r['variant']}" for r in odd) + ")" if odd else "")]
    cd = [t for t in sampled if t["profile"] == "validating"]
    L.append(f"* Of the {len(cd)} sampled validating resolvers, "
             f"{sum(t['broken answered with CD'] >= 1 for t in cd)} returned data for at least one broken "
             f"name with CD set, {sum(t['broken answered with CD'] == t['broken names'] for t in cd)} for all.")
    for k in ("RRSIG without DO", "AD without DO"):
        L.append(f"* Sampled resolvers with {k} (L1 V3): {sum(t[k] == 'yes' for t in sampled)} "
                 f"of {sum(t[k] != '' for t in sampled)} that replied")
    L.append(f"* Sampled resolvers that returned an EDE code at least once: "
             f"{sum(t['gave EDE'] == 'yes' for t in sampled)} of {len(sampled)}")
    with open(os.path.join(out_dir, "findings.md"), "a") as f:
        f.write("\n".join(L) + "\n")


def write_open(results, out_dir):
    os.makedirs(writable(out_dir), exist_ok=True)
    rows = classify_rows(load(results))
    listed = []
    if os.path.exists(RESOLVERS):
        with open(RESOLVERS) as f:
            listed = [x.strip() for x in f if x.strip()]
    table = open_summary(rows, out_dir, listed)
    open_matrix(rows, out_dir)
    open_findings(rows, table, out_dir)
    return rows, table


def write_all(results, out_dir):
    os.makedirs(writable(out_dir), exist_ok=True)
    rows = classify_rows(load(results))
    matrix(rows, out_dir)
    ede_table(rows, out_dir)
    downgrade_scores(rows, out_dir)
    diffs = unstable(rows, out_dir)
    cmp = compare_v1(rows, out_dir)
    findings(rows, diffs, out_dir, cmp)
    return rows, diffs


def main(argv):
    args = argv[1:]
    out = args[args.index("--out") + 1] if "--out" in args else EXP
    opens = [args[args.index("--open") + 1]] if "--open" in args else sorted(glob.glob(f"{RES}/open_*.jsonl"))[-1:]
    paths = [a for a in args if a.endswith(".jsonl") and a not in opens] \
        or sorted(glob.glob(f"{RES}/lab_*.jsonl"))[-1:]
    if not paths:
        raise SystemExit(f"no lab results in {RES}/")
    rows, diffs = write_all(paths[0], out)
    print(f"{len(rows)} rows from {paths[0]}; {len(diffs)} unstable cells; written to {out}/")
    if opens:
        rows, table = write_open(opens[0], out)
        print(f"{len(rows)} rows from {opens[0]}; {len(table)} open resolvers")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
