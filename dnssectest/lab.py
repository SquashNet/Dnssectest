"""Lab controller (host side; standard library and the docker CLI only).

Hard rules enforced here: containers never publish ports (no -p/-P is ever
built), lab containers attach only to the network dnslab, and check_network()
must pass before any lab run. dnslab allows outgoing queries: the resolvers
use the real root, the real TLD and the name server of the domain.
"""
import json
import os
import shutil
import subprocess
import time

from .config import BUILD_DIR, ROOT

BUILD = os.path.join(ROOT, BUILD_DIR)
ROOTDATA = os.path.join(ROOT, "rootdata")
NETWORK = "dnslab"
SUBNET = "172.30.53.0/24"
NET = "172.30.53."
IMAGES = ("tools", "bind", "unbound", "knot", "pdns", "dnsmasq")
UID = f"{os.getuid()}:{os.getgid()}"

class DockerError(RuntimeError):
    pass


def docker(*args, check=True, timeout=600, capture=True):
    for a in args:
        if a in ("-p", "-P") or str(a).startswith(("--publish", "-p=")):
            raise DockerError("publishing ports is forbidden")
    r = subprocess.run(["docker", *args], capture_output=capture, text=True, timeout=timeout)
    if check and r.returncode != 0:
        raise DockerError(f"docker {' '.join(args)}: {r.stderr.strip()}")
    return r


class Lab:
    def __init__(self, root=ROOT, services=None, prefix="dt-"):
        self.root = root
        self.build = os.path.join(root, BUILD_DIR)
        self.services = dict(services or {})
        self.prefix = prefix

    # -- network and images
    def create_network(self):
        """dnslab with outgoing access. An old internal dnslab is replaced, but
        only when no container, running or stopped, is attached to it."""
        r = docker("network", "inspect", NETWORK, check=False)
        if r.returncode == 0:
            if not json.loads(r.stdout)[0].get("Internal"):
                return
            users = docker("ps", "-a", "--filter", f"network={NETWORK}", "--format", "{{.Names}}").stdout.split()
            if users:
                raise DockerError(f"old internal {NETWORK} still has containers: {users}")
            docker("network", "rm", NETWORK)
        docker("network", "create", "--subnet", SUBNET, NETWORK)

    def build_images(self):
        for n in IMAGES:
            docker("build", "-q", "-t", f"dt-{n}", os.path.join(self.root, "docker", n), timeout=1800)

    # -- containers
    def cname(self, name):
        return self.prefix + name

    def add_service(self, name, image, ip, command, tmpfs=(), mounts=()):
        self.services[name] = (image, ip, list(command), list(tmpfs), list(mounts))

    def _run_args(self, name):
        spec = self.services[name]
        image, ip, command, tmpfs = spec[:4]
        mounts = spec[4] if len(spec) > 4 else []
        args = ["run", "-d", "--name", self.cname(name), "--network", NETWORK, "--ip", ip,
                "--label", "dnssectest=lab", "-v", f"{self.build}:/build:ro"]
        for src, dst in mounts:
            args += ["-v", f"{src}:{dst}:ro"]
        for t in tmpfs:
            args += ["--tmpfs", t]
        return args + [image, *command]

    def start(self, name):
        if docker("inspect", self.cname(name), check=False).returncode == 0:
            return
        docker(*self._run_args(name))

    def fresh(self, name):
        """Remove and run again; cache directories are on tmpfs."""
        docker("rm", "-f", self.cname(name), check=False)
        docker(*self._run_args(name))

    def logs(self, name, tail=200):
        r = docker("logs", "--tail", str(tail), self.cname(name), check=False)
        return r.stdout + r.stderr

    def running(self):
        r = docker("ps", "-a", "--filter", "label=dnssectest=lab", "--format", "{{.Names}}")
        return [x for x in r.stdout.split() if x]

    def stop_all(self):
        names = self.running()
        if names:
            docker("rm", "-f", *names, check=False)

    # -- tools container
    def tools(self, cmd, network=NETWORK, ip=NET + "41", timeout=600):
        """Run a command in a throwaway tools container."""
        args = ["run", "--rm", "--user", UID, "-e", "HOME=/tmp", "--network", network,
                "-v", f"{self.root}:/work", "-w", "/work"]
        if network == NETWORK:
            args += ["--ip", ip, "--label", "dnssectest=lab"]
        return docker(*args, "dt-tools", *cmd, check=False, timeout=timeout)

    def run_probe(self, args, timeout=120):
        return self.tools(["python3", "-m", "dnssectest.probe", *args], timeout=timeout)

    def wait_ready(self, ip, timeout=15):
        """Any reply to version.bind CH TXT (even REFUSED) means ready."""
        end = time.time() + timeout
        while time.time() < end:
            r = self.tools(["dig", f"@{ip}", "version.bind", "CH", "TXT", "+time=1", "+tries=1"], timeout=30)
            if "status:" in r.stdout:
                return True
            time.sleep(0.5)
        return False

    # -- network check
    def check_network(self, configs=None):
        """Raise unless: dnslab has outgoing access, no lab container publishes
        a port or is on another network, every resolver in configs answers the
        prober, and a query to 192.0.2.1 (no DNS server) gets no reply."""
        problems = []
        net = json.loads(docker("network", "inspect", NETWORK).stdout)[0]
        if net.get("Internal"):
            problems.append("dnslab is internal")
        for name, c in (configs or {}).items():
            self.fresh(name)
        for name in self.running():
            info = json.loads(docker("inspect", name).stdout)[0]
            ports = (info.get("NetworkSettings") or {}).get("Ports") or {}
            bindings = (info.get("HostConfig") or {}).get("PortBindings") or {}
            if any(ports.values()) or any(bindings.values()) or info["HostConfig"].get("PublishAllPorts"):
                problems.append(f"{name} publishes ports: {ports or bindings}")
            nets = set((info["NetworkSettings"].get("Networks") or {}).keys())
            if nets != {NETWORK}:
                problems.append(f"{name} is on {sorted(nets)}")
        for name, c in (configs or {}).items():
            if not self.wait_ready(c.ip):
                problems.append(f"{name} on {c.ip} does not answer the prober")
        r = self.tools(["dig", "@192.0.2.1", ".", "NS", "+time=2", "+tries=1"], timeout=60)
        if "status:" in r.stdout:
            problems.append("a query to 192.0.2.1 got a reply: port 53 is intercepted")
        if problems:
            raise DockerError("network check failed: " + "; ".join(problems))
        return True


# ---------------------------------------------------------------- resolver configs
def root_anchors(path=os.path.join(ROOTDATA, "root.ds")):
    """Every DS of the real root zone, as 'tag alg digesttype DIGEST'. All are
    given to every resolver, since the root key may be changing."""
    with open(path) as f:
        out = [l.split(" DS ", 1)[1].strip() for l in f if " DS " in l]
    if not out:
        raise DockerError(f"no trust anchor in {path}")
    return out


class ResolverConfig:
    """Renders a resolver config into build/resolvers/; image, ip, command."""
    name = image = ip = None

    def render(self, anchors, root_hint):
        raise NotImplementedError

    def command(self):
        raise NotImplementedError

    def write(self, build=BUILD):
        d = os.path.join(build, "resolvers")
        os.makedirs(d, exist_ok=True)
        shutil.copyfile(os.path.join(ROOTDATA, "root.hints"), os.path.join(d, "root.hints"))
        for fn, text in self.render(root_anchors(), "/build/resolvers/root.hints").items():
            with open(os.path.join(d, fn), "w") as f:
                f.write(text)

    def service(self):
        return (self.image, self.ip, self.command(), ["/tmp"])


class Unbound(ResolverConfig):
    """Minimal own unbound.conf: root trust anchors and root hints, no Debian
    conf.d, no auto-trust-anchor-file. Compiled defaults otherwise."""
    image = "dt-unbound"

    def __init__(self, hardened=False, iterator_only=False):
        self.hardened, self.iterator_only = hardened, iterator_only
        self.name = "unbound-forwardee" if iterator_only else ("unbound-hard" if hardened else "unbound")
        self.ip = NET + ("29" if iterator_only else ("22" if hardened else "21"))

    def render(self, anchors, root_hint):
        lines = ["server:", "  interface: 0.0.0.0", "  port: 53",
                 "  access-control: 172.30.53.0/24 allow", "  do-ip6: no",
                 "  do-daemonize: no", '  username: ""', '  chroot: ""', '  directory: "/tmp"',
                 '  pidfile: ""', "  use-syslog: no", '  logfile: ""', "  verbosity: 1",
                 f'  root-hints: "{root_hint}"']
        if self.iterator_only:
            lines.append('  module-config: "iterator"')
        else:
            lines += ["  val-log-level: 2"] + [f'  trust-anchor: ". DS {d}"' for d in anchors]
        if self.hardened:
            lines += ["  harden-algo-downgrade: yes", "  ede: yes"]
        return {f"{self.name}.conf": "\n".join(lines) + "\n"}

    def command(self):
        return ["unbound", "-d", "-c", f"/build/resolvers/{self.name}.conf"]


class Bind(ResolverConfig):
    name, image, ip = "bind", "dt-bind", NET + "20"

    def render(self, anchors, root_hint):
        static = "\n".join('  . static-ds {} {} {} "{}";'.format(*d.split()) for d in anchors)
        return {"bind.conf": f"""options {{
  directory "/tmp";
  listen-on {{ any; }};
  listen-on-v6 {{ none; }};
  recursion yes;
  allow-query {{ 172.30.53.0/24; }};
  allow-recursion {{ 172.30.53.0/24; }};
  dnssec-validation yes;
  pid-file none;
}};
trust-anchors {{
{static}
}};
zone "." {{ type hint; file "{root_hint}"; }};
"""}

    def command(self):
        return ["named", "-4", "-g", "-c", "/build/resolvers/bind.conf"]


class Knot(ResolverConfig):
    """kresd defaults, except: our root trust anchors as a static set (no RFC
    5011 refresh) and our copy of the root hints."""
    name, image, ip = "knot", "dt-knot", NET + "23"

    def render(self, anchors, root_hint):
        ds = "\n".join(f"trust_anchors.add('. DS {d}')" for d in anchors)
        return {"knot.conf": f"""net.ipv6 = false
net.listen('0.0.0.0', 53, {{ kind = 'dns' }})
modules.load('hints > iterate')
pcall(trust_anchors.remove, '.')
{ds}
hints.root_file('{root_hint}')
"""}

    def command(self):
        return ["kresd", "-n", "-c", "/build/resolvers/knot.conf", "/tmp"]


class Pdns(ResolverConfig):
    """Defaults, with our root trust anchors and root hints. The version
    check at secpoll.powerdns.com is off: it has nothing to do with
    validation and would add outside queries at every fresh start."""
    name, image, ip = "pdns", "dt-pdns", NET + "24"

    def render(self, anchors, root_hint):
        ds = "\n".join(f"    - {d}" for d in anchors)
        return {"pdns/recursor.yml": f"""incoming:
  listen:
  - 0.0.0.0
  allow_from:
  - 172.30.53.0/24
recursor:
  hint_file: {root_hint}
  socket_dir: /tmp
  security_poll_suffix: ''
dnssec:
  trustanchors:
  - name: .
    dsrecords:
{ds}
logging:
  disable_syslog: true
"""}

    def write(self, build=BUILD):
        os.makedirs(os.path.join(build, "resolvers", "pdns"), exist_ok=True)
        super().write(build)

    def command(self):
        return ["pdns_recursor", "--config-dir=/build/resolvers/pdns"]


class Dnsmasq(ResolverConfig):
    """dnsmasq validates and forwards to the iterator only Unbound on .29."""
    name, image, ip = "dnsmasq", "dt-dnsmasq", NET + "25"
    upstream = NET + "29"

    def render(self, anchors, root_hint):
        return {}

    def command(self):
        return ["dnsmasq", "-k", "--conf-file=/dev/null", "--no-resolv", "--no-hosts",
                f"--server={self.upstream}", "--dnssec",
                *("--trust-anchor=.," + ",".join(d.split()) for d in root_anchors()),
                "--log-queries", "--log-facility=-"]


def resolver_configs():
    """Matrix columns in order. dnsmasq needs the forwardee too."""
    return {"bind": Bind(), "unbound": Unbound(), "unbound-hard": Unbound(hardened=True),
            "knot": Knot(), "pdns": Pdns(), "dnsmasq": Dnsmasq()}


FORWARDEE = Unbound(iterator_only=True)
