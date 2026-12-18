"""Settings from config.json (standard library only).

ns_names are relative to the domain unless they end in a dot. Nothing in the
code names a domain: example.com and 192.0.2.53 are offline values.
"""
import ipaddress
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PATH = os.path.join(ROOT, "config.json")
BUILD_DIR, KEYS_DIR = "build_v2", "keys"
RES, EXP = "results_v2", "results_export_v2"
FROZEN = ("results", "results_export", "build")      # the 12 December data


class Settings:
    def __init__(self, domain, ns_ip, ns_ip2="", ns_names=("ns1",)):
        self.domain = domain.strip().lower().rstrip(".") + "."
        self.ns_ip = str(ipaddress.IPv4Address(ns_ip))
        self.ns_ip2 = str(ipaddress.IPv4Address(ns_ip2)) if ns_ip2 else ""
        self.ns_names = [n.lower() if n.endswith(".") else f"{n.lower()}.{self.domain}"
                         for n in (x.removesuffix("." + self.domain.rstrip(".")) for x in ns_names)]

    @classmethod
    def load(cls, path=PATH):
        with open(path) as f:
            d = json.load(f)
        return cls(d["domain"], d["ns_ip"], d.get("ns_ip2") or "", d.get("ns_names") or ["ns1"])

    def ns_addresses(self):
        """[(name, address)]: the second name uses ns_ip2 if there is one."""
        return [(n, self.ns_ip2 if i == 1 and self.ns_ip2 else self.ns_ip)
                for i, n in enumerate(self.ns_names)]

    @property
    def offline(self):
        """True for the placeholder values (RFC 5737 address)."""
        return ipaddress.IPv4Address(self.ns_ip) in ipaddress.IPv4Network("192.0.2.0/24")


SETTINGS = Settings.load()


def writable(path):
    """Return path, or raise if it lies in a folder of the 12 December run."""
    full = os.path.realpath(path if os.path.isabs(path) else os.path.join(ROOT, path))
    for d in FROZEN:
        base = os.path.realpath(os.path.join(ROOT, d))
        if full == base or full.startswith(base + os.sep):
            raise SystemExit(f"{path} is in {d}/, which holds the 12 December data: not written")
    return path
