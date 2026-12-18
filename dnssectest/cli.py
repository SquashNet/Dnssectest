"""Command line (host side, standard library only).

python3 -m dnssectest.cli build | selfcheck | authcheck [IP] | authcheck offline | labup | network |
                          labrun [pilot|full] | labdown | qualify | openrun | forwarders LOG | report
Commands that need dnspython run inside the tools container.
"""
import sys

from .lab import UID, Lab, docker, resolver_configs


def _tools(lab, *cmd):
    r = lab.tools(list(cmd), network="none")
    sys.stdout.write(r.stdout)
    sys.stderr.write(r.stderr)
    return r.returncode


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        print(__doc__)
        return 2
    cmd, rest = argv[0], argv[1:]
    lab = Lab()
    if cmd == "build":
        return _tools(lab, "python3", "-m", "dnssectest.zonetool", "build", *rest)
    if cmd == "selfcheck":
        return _tools(lab, "python3", "-m", "dnssectest.zonetool", "selfcheck")
    if cmd == "labup":
        lab.create_network()
        print("network dnslab ready (outgoing queries allowed, no published ports)")
        return 0
    if cmd == "network":
        from .labrun import setup
        configs = resolver_configs()
        setup(lab, configs)
        lab.check_network(configs)
        print("network check OK")
        return 0
    if cmd == "authcheck" and rest[:1] == ["offline"]:
        return _tools(lab, "sh", "dnssectest/offline_check.sh")
    if cmd == "forwarders":
        return _tools(lab, "python3", "-m", "dnssectest.openrun", "forwarders", *rest)
    if cmd == "authcheck":
        r = lab.tools(["python3", "-m", "dnssectest.authcheck", *rest])
        sys.stdout.write(r.stdout)
        sys.stderr.write(r.stderr)
        return r.returncode
    if cmd == "labdown":
        lab.stop_all()
        print("lab containers removed (network and images kept)")
        return 0
    if cmd == "labrun":
        from . import labrun
        return labrun.main(["labrun", *(rest or ["full"])])
    if cmd in ("qualify", "openrun"):
        # Part B: default bridge network, never dnslab, no published ports.
        steps = ["qualify"] if cmd == "qualify" else ["alive", "run"]
        for step in steps:
            r = docker("run", "--rm", "--user", UID, "-e", "HOME=/tmp", "--network", "bridge",
                       "-v", f"{lab.root}:/work", "-w", "/work", "dt-tools", "python3", "-B", "-u",
                       "-m", "dnssectest.openrun", step, check=False, timeout=7200, capture=False)
            if r.returncode:
                return r.returncode
        return 0
    if cmd == "report":
        from . import report
        return report.main(["report", *rest])
    print(f"unknown command {cmd}")
    return 2


if __name__ == "__main__":
    sys.exit(main())
