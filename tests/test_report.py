"""Render a small known matrix."""
import csv
import json
import os

import pytest

from dnssectest.report import write_all, write_open


def row(p, col, case, var, rcode, ad=False, answers=(), ede=()):
    return {"pass": p, "column": col, "case": case, "variant": var, "rcode": rcode,
            "ad": ad, "has_rrsig": False, "answers": list(answers), "ede": [[e, ""] for e in ede]}


def test_small_matrix(tmp_path):
    rows = [
        row(1, "unbound", "L1", "V1", "NOERROR", True, ["192.0.2.1"]),
        row(1, "unbound", "L4", "V1", "SERVFAIL", ede=[6]),
        row(1, "knot", "L1", "V1", "NOERROR", True, ["192.0.2.1"]),
        row(1, "knot", "L4", "V1", "NOERROR", False, ["192.0.2.4"]),
        row(2, "unbound", "L1", "V1", "NOERROR", True, ["192.0.2.1"]),
        row(2, "unbound", "L4", "V1", "SERVFAIL"),          # EDE differs: unstable
        row(2, "knot", "L1", "V1", "NOERROR", True, ["192.0.2.1"]),
        row(2, "knot", "L4", "V1", "NOERROR", False, ["192.0.2.4"]),
    ]
    src = tmp_path / "r.jsonl"
    src.write_text("\n".join(json.dumps(r) for r in rows))
    out = tmp_path / "out"
    _, diffs = write_all(str(src), str(out))
    with open(out / "lab_matrix.csv") as f:
        m = {(r["case"], r["variant"]): r for r in csv.DictReader(f)}
    assert m[("L1", "V1")]["unbound"] == "SECURE"
    assert m[("L4", "V1")]["unbound"] == "SERVFAIL ede6"
    assert m[("L4", "V1")]["knot"] == "INSECURE FAIL"
    assert m[("L2", "V1")]["knot"] == "missing"
    assert len(diffs) == 1 and diffs[0][:3] == ["unbound", "L4", "V1"]
    text = (out / "findings.md").read_text()
    assert "knot: L4 V1 INSECURE FAIL" in text
    for fn in ("lab_matrix.md", "ede_table.csv", "ede_table.md", "unstable_cells.csv"):
        assert os.path.getsize(out / fn) > 0


def test_downgrade_scores(tmp_path):
    rows = [row(1, "unbound", "L16", "V1", "NOERROR", True, ["192.0.2.16"]),
            row(1, "unbound-hard", "L16", "V1", "SERVFAIL"),
            row(1, "pdns", "L17", "V1", "NOERROR", False, ["192.0.2.17"])]
    src = tmp_path / "r.jsonl"
    src.write_text("\n".join(json.dumps(r) for r in rows))
    write_all(str(src), str(tmp_path / "out"))
    with open(tmp_path / "out" / "downgrade_scores.csv") as f:
        m = {(r["case"], r["column"]): (r["RFC score"], r["slides score"]) for r in csv.DictReader(f)}
    assert m == {("L16", "unbound"): ("PASS", "FAIL"), ("L16", "unbound-hard"): ("FAIL", "PASS"),
                 ("L17", "pdns"): ("FAIL", "FAIL")}
    with open(tmp_path / "out" / "lab_matrix.csv") as f:
        cells = {(r["case"], r["variant"]): r for r in csv.DictReader(f)}
    assert cells[("L16", "V1")]["unbound"] == "SECURE (allowed)"
    assert cells[("L17", "V1")]["pdns"] == "INSECURE FAIL"


def test_v1_exports_are_never_written(tmp_path):
    src = tmp_path / "r.jsonl"
    src.write_text(json.dumps(row(1, "unbound", "L1", "V1", "NOERROR", True, ["192.0.2.1"])))
    for out in ("results_export", "results"):
        with pytest.raises(SystemExit):
            write_all(str(src), out)


def test_open_tables(tmp_path, monkeypatch):
    (tmp_path / "list.txt").write_text("8.8.8.8\n9.1.1.1\n9.1.1.2\n")
    monkeypatch.setattr("dnssectest.report.RESOLVERS", str(tmp_path / "list.txt"))
    def r(server, case, var, rcode, ad=False):
        return {**row(1, "", case, var, rcode, ad), "server": server}
    rows = []
    for s, kinds in (("8.8.8.8", ("NOERROR", True, "SERVFAIL", False)),
                     ("9.1.1.1", ("NOERROR", False, "NOERROR", False)),
                     ("9.1.1.2", ("NOERROR", True, "NOERROR", True))):
        rows.append(r(s, "L1", "V1", kinds[0], kinds[1]))
        rows += [r(s, c, "V1", kinds[2], kinds[3]) for c in ("L4", "L8")]
    src = tmp_path / "o.jsonl"
    src.write_text("\n".join(json.dumps(x) for x in rows))
    _, table = write_open(str(src), str(tmp_path))
    assert [table[s]["profile"] for s in ("8.8.8.8", "9.1.1.1", "9.1.1.2")] == \
        ["validating", "not validating", "unsafe"]
    with open(tmp_path / "open_matrix.csv") as f:
        m = {x["id"]: x for x in csv.DictReader(f)}
    assert m["L4"]["Google 8.8.8.8"] == "SERVFAIL"
    assert (m["L4"]["sampled SECURE"], m["L4"]["sampled INSECURE"], m["L4"]["sampled FAIL"]) == ("1", "1", "2")
    for fn in ("open_summary.csv", "open_matrix.csv", "findings.md"):
        assert "9.1.1." not in (tmp_path / fn).read_text()      # numbers, not addresses
    with open(tmp_path / "open_summary.csv") as f:
        assert [x["server"] for x in csv.DictReader(f)] == ["8.8.8.8", "r2", "r3"]


def test_compare_with_12_december(tmp_path):
    from dnssectest.report import classify_rows, compare_v1
    old = [row(1, "unbound", "L1", "V1", "NOERROR", True, ["192.0.2.1"]),
           row(1, "unbound", "L4", "V1", "NOERROR", False, ["192.0.2.4"]),
           row(1, "unbound", "L16", "V1", "SERVFAIL")]
    new = [row(1, "unbound", "L1", "V1", "NOERROR", True, ["192.0.2.1"]),
           row(1, "unbound", "L4", "V1", "SERVFAIL"),
           row(1, "unbound", "L16", "V1", "NOERROR", True, ["192.0.2.16"])]
    v1 = tmp_path / "old.jsonl"
    v1.write_text("\n".join(json.dumps(r) for r in old))
    cmp = compare_v1(classify_rows(new), str(tmp_path), str(v1))
    st = {(r["case"], r["variant"]): r["status"] for r in cmp}
    assert st[("L1", "V1")] == "same"
    assert st[("L4", "V1")] == "changed"
    assert st[("L16", "V1")] == "not comparable"
    text = (tmp_path / "compare_12dec.md").read_text()
    assert "| L4 | V1 | unbound | INSECURE | SERVFAIL |" in text
    assert compare_v1(classify_rows(new), str(tmp_path), str(tmp_path / "none.jsonl")) is None
