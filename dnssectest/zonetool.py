"""Tools container entry for build and selfcheck.

python3 -m dnssectest.zonetool build | selfcheck
"""
import sys

from .config import BUILD_DIR
from .zones import LabPlan, build_lab, selfcheck


def report(results):
    bad = 0
    for case, check, ok, detail in results:
        bad += not ok
        print(f"{'PASS' if ok else 'FAIL'} {case:6} {check}" + (f" :: {detail}" if detail else ""))
    cases = {c for c, *_ in results if c != "domain"}
    print(f"selfcheck: {len(results) - bad} PASS, {bad} FAIL, {len(cases)} cases and the domain")
    return 1 if bad else 0


def main(argv):
    cmd = argv[1] if len(argv) > 1 else ""
    if cmd == "build":
        plan = build_lab(out_dir=BUILD_DIR)
        print(f"built {len(plan.zones)} zones for {plan.plan['domain']} into {BUILD_DIR}/")
        return report(selfcheck(plan))
    if cmd == "selfcheck":
        return report(selfcheck(LabPlan.load(BUILD_DIR)))
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
