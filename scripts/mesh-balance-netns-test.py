#!/usr/bin/env python3
"""Balanced names and stopped members across three simulated hosts, without
root or VMs.

  scripts/mesh-balance-netns-test.py [--mtu N] [path/to/arsonist]

Each host is a network namespace running the real `arsonist stack network
up` and `arsonist mesh run`; the default binary is target/debug/arsonist. A
unit is a namespace behind an arsvc tap's stand-in, and its supervisor is
this script, which holds the unit's run.lock and writes its `live` file as
`arsonist stack run` would. Every host's stacks lock is held through the
checks of balanced names, as a slow boot would hold it: none of what they
check may wait for it.

  h1 arson-1: client 10.78.0.1, garage 10.78.0.2   h2 arson-2: garage 10.78.0.17
              direct 10.78.0.3                      h3 arson-3: garage 10.78.0.33
  s3 = all three garages, 3900/tcp; direct links to garages 1 and 2 themselves

With --mtu 9000 and the wireguard module loaded, kernel WireGuard carries
the pairs instead of the iroh carriage. Needs unshare, nsenter, iproute2 and
nft, as an ordinary user.
"""

import argparse
import collections
import concurrent.futures
import ctypes
import errno
import fcntl
import json
import os
import pathlib
import re
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

LIBC = ctypes.CDLL(None, use_errno=True)
CLONE_NEWNET = 0x40000000
PORT = 3900
DIGEST = "sha256:" + "0123456789abcdef" * 4
BLOCKS = {1: "10.78.0.0/28", 2: "10.78.0.16/28", 3: "10.78.0.32/28"}
CLIENT = "10.78.0.1"
DIRECT = "10.78.0.3"
GARAGE = {1: "10.78.0.2", 2: "10.78.0.17", 3: "10.78.0.33"}
# What the rules allow a change to take (network.balanced.failover, .lost).
LIMIT = 2.0

results = collections.Counter()


def check(rule, what, ok, detail=""):
    results["PASS" if ok else "FAIL"] += 1
    print(f"{'PASS' if ok else 'FAIL'}  [{rule}] {what}{': ' + str(detail) if detail != '' else ''}", flush=True)


def run(*command, ns=None, stdin=None):
    if ns:
        command = ("nsenter", f"--net=/run/netns/{ns}", "--", *command)
    done = subprocess.run(command, input=stdin, text=True, capture_output=True)
    if done.returncode:
        sys.exit(f"{' '.join(command)}: {done.stderr or done.stdout}")
    return done.stdout


def sh(script, ns=None):
    return run("sh", "-ec", script, ns=ns)


def within(ns, function):
    """FUNCTION's result, run on a thread that has entered NS."""
    out = {}

    def enter():
        fd = os.open(f"/run/netns/{ns}", os.O_RDONLY)
        if LIBC.setns(fd, CLONE_NEWNET):
            raise OSError(ctypes.get_errno(), "setns")
        os.close(fd)
        out["value"] = function()

    thread = threading.Thread(target=enter)
    thread.start()
    thread.join()
    return out["value"]


def until(what, seconds, condition):
    """How long CONDITION took to hold."""
    start = time.monotonic()
    while not condition():
        if time.monotonic() - start > seconds:
            sys.exit(f"{what}: not within {seconds} s")
        time.sleep(0.01)
    return time.monotonic() - start


class Host:
    def __init__(self, work, binary, n):
        self.n, self.ns, self.binary = n, f"h{n}", binary
        self.dir = work / self.ns
        self.config = work / f"{self.ns}.toml"
        self.stacks = self.dir / "state/stacks"
        self.stacks.mkdir(parents=True)
        self.mesh = None

    def arsonist(self, *args):
        return run(self.binary, "--config", str(self.config), *args, ns=self.ns)

    def configure(self, ids):
        peers = [m for m in BLOCKS if m != self.n and m in ids]
        lines = [
            f'state_dir = "{self.dir}/state"',
            '[network]\nsubnet = "172.30.0.0/16"\nuplink = "eth0"',
            f'[stacks]\nkernel = "example.org/kernel@{DIGEST}"\nsubnet = "172.31.0.0/24"',
            f'[mesh]\nname = "arson-{self.n}"\nkey_file = "{self.dir}/mesh.key"',
        ]
        if ids:
            hosts = ", ".join(f'arson-{m} = "{block}"' for m, block in BLOCKS.items())
            garages = ", ".join(f'"garage.arson-{m}"' for m in BLOCKS)
            lines += ["[mesh.hosts]", *(f'arson-{m} = "{ids[m]}"' for m in peers)]
            lines += ["[mesh.addresses]", *(f'arson-{m} = ["192.168.50.{m}:7843"]' for m in peers)]
            lines += [
                f'[networks.s3]\nsubnet = "10.78.0.0/24"\ntransport = "direct"\nhosts = {{ {hosts} }}',
                f"names = {{ s3 = [{garages}] }}",
            ]
        self.config.write_text("\n".join(lines) + "\n")

    def plug(self, block, unit, address):
        """UNIT's tap and `eth0`, set up as its supervisor and init do."""
        ns = f"{unit}{self.n}"
        gateway, guest = f"172.31.0.{block * 4 + 1}", f"172.31.0.{block * 4 + 2}"
        sh(f"""ip link add arsvc{block} netns {self.ns} type veth peer name eth0 netns {ns}
            ip -n {self.ns} addr add {gateway}/30 dev arsvc{block}
            ip -n {self.ns} link set arsvc{block} up
            ip -n {self.ns} route replace {address}/32 dev arsvc{block}
            ip -n {ns} link set lo up
            ip -n {ns} addr add {guest}/30 dev eth0
            ip -n {ns} addr add {address}/32 dev eth0
            ip -n {ns} link set eth0 up
            ip -n {ns} route add 10.78.0.0/24 via {gateway} src {address} mtu 1414""")

    def unplug(self, block):
        """The unit's VM ends with nothing said, and its supervisor removes
        its tap."""
        sh(f"ip -n {self.ns} link del arsvc{block}")

    def register(self, units):
        """UNITS: (stack, unit, address, serves, link targets), each on the
        next arsvc tap."""
        blocks, members = {}, {}
        for block, (stack, unit, address, serves, targets) in enumerate(units):
            network = {"links": {target: [f"{PORT}/tcp"] for target in targets}}
            network |= {"serve": [f"{PORT}/tcp"]} if serves else {}
            service = {"image": f"example.org/x@{DIGEST}", "networks": {"s3": network}}
            (self.stacks / stack).mkdir()
            (self.stacks / stack / "stack.json").write_text(
                json.dumps({"name": stack, "services": {unit: service}})
            )
            blocks[stack] = {unit: block}
            members[unit] = {"address": address, "stack": stack, "unit": unit}
            sh(f"ip netns add {unit}{self.n}")
            self.plug(block, unit, address)
        (self.stacks / "addresses.json").write_text(
            json.dumps({"stacks": blocks, "members": {"s3": members}})
        )

    def name(self):
        """The address this host gave s3."""
        return json.loads((self.stacks / "addresses.json").read_text())["names"]["s3"]["s3"]

    def start(self):
        log = open(self.dir / "mesh.log", "a")
        command = ["nsenter", f"--net=/run/netns/{self.ns}", "--", self.binary]
        self.mesh = subprocess.Popen(
            [*command, "--config", str(self.config), "mesh", "run"], stdout=log, stderr=log
        )

    def status(self):
        try:
            return json.loads((self.dir / "state/mesh/status.json").read_text())
        except (FileNotFoundError, json.JSONDecodeError):
            return {"peers": [], "names": []}

    def connected(self):
        return sum(p["state"] == "connected" for p in self.status()["peers"])

    def links(self):
        return {p.get("link") for p in self.status()["peers"]}

    def table(self):
        return run("nft", "list", "table", "ip", "arsonist_balance", ns=self.ns)

    def members(self):
        """How each garage is by this host's status: "live" or why not."""
        return {
            int(m["name"][-1]): "live" if m["live"] else m["why"]
            for name in self.status()["names"]
            for m in name["members"]
        }


class Garage:
    """One garage's supervisor and process: it answers each connection with
    its own number and the address it sees, then echoes."""

    def __init__(self, host):
        self.host = host
        self.dir = host.stacks / "s3/units/garage"
        self.dir.mkdir(parents=True)
        self.lock = None
        within(f"garage{host.n}", self.listen)

    def listen(self):
        server = socket.create_server(("0.0.0.0", PORT), backlog=128)

        def serve(connection, peer):
            try:
                connection.sendall(f"{self.host.n} {peer[0]}\n".encode())
                while data := connection.recv(4096):
                    connection.sendall(data)
            except OSError:
                pass

        def accept():
            while True:
                threading.Thread(target=serve, args=server.accept(), daemon=True).start()

        threading.Thread(target=accept, daemon=True).start()

    def boot(self, state="live"):
        self.lock = open(self.dir / "run.lock", "w")
        fcntl.flock(self.lock, fcntl.LOCK_EX)
        (self.dir / "running.json").write_text("{}")
        self.write(state)

    def write(self, state):
        (self.dir / "live.new").write_text(state + "\n")
        os.rename(self.dir / "live.new", self.dir / "live")

    def unlist(self):
        (self.dir / "live").unlink()

    def exit(self):
        """The VM ends, however it ends: its lock goes and its file stays, as
        when its supervisor was killed."""
        self.lock.close()


def dial(ns, address, port=PORT, timeout=3.0):
    """The socket and the garage that answered, or None and the error."""

    def connect():
        start = time.monotonic()
        sock = socket.socket()
        sock.settimeout(timeout)
        try:
            sock.connect((address, port))
            number, seen = sock.recv(64).decode().split()
            return sock, int(number), seen
        except OSError as e:
            sock.close()
            name = errno.errorcode.get(e.errno, type(e).__name__)
            return None, name, time.monotonic() - start

    return within(ns, connect)


def refused(ns, address, count=1):
    """Whether COUNT connections opened at once were all refused at once,
    and what became of them."""
    with concurrent.futures.ThreadPoolExecutor(count) as pool:
        dialled = list(pool.map(lambda _: dial(ns, address), range(count)))
    for sock, _, _ in dialled:
        if sock:
            sock.close()
    outcomes = collections.Counter(outcome for _, outcome, _ in dialled)
    if outcomes != {"ECONNREFUSED": count}:
        return False, dict(outcomes)
    slowest = max(took for _, _, took in dialled)
    return slowest < 0.5, f"{slowest:.3f} s"


def checksum(data):
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def send_outside_window(ns, sock):
    """One segment of SOCK's connection far outside its window, from its own
    end. conntrack calls it invalid and leaves it addressed to the name. A
    reset that answered it would fit the connection and end it."""
    repair, repair_queue, queue_seq = 19, 20, 21
    sock.setsockopt(socket.IPPROTO_TCP, repair, 1)
    ends = []
    for queue in (2, 1):  # What it sends next, and what it expects next.
        sock.setsockopt(socket.IPPROTO_TCP, repair_queue, queue)
        ends.append(sock.getsockopt(socket.IPPROTO_TCP, queue_seq) & 0xFFFFFFFF)
    sock.setsockopt(socket.IPPROTO_TCP, repair, -1)
    (source, sport), (name, dport) = sock.getsockname(), sock.getpeername()
    addresses = socket.inet_aton(source) + socket.inet_aton(name)
    far = (ends[0] + (1 << 30)) & 0xFFFFFFFF
    tcp = struct.pack("!HHIIBBHHH", sport, dport, far, ends[1], 5 << 4, 0x10, 1024, 0, 0)
    pseudo = addresses + struct.pack("!HH", socket.IPPROTO_TCP, len(tcp))
    tcp = tcp[:16] + struct.pack("!H", checksum(pseudo + tcp)) + tcp[18:]
    ip = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(tcp), 0, 0, 64, socket.IPPROTO_TCP, 0)

    def send():
        with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW) as raw:
            raw.sendto(ip + addresses + tcp, (name, 0))

    within(ns, send)


def spread(ns, address, count):
    """Which garages COUNT new connections reached."""
    reached = collections.Counter()
    for _ in range(count):
        sock, who, _ = dial(ns, address)
        reached[who] += 1
        if sock:
            sock.close()
    return dict(sorted(reached.items(), key=str))


def hold(ns, address, wanted):
    """An open connection to garage WANTED."""
    for _ in range(200):
        sock, who, _ = dial(ns, address)
        if who == wanted:
            return sock
        if sock:
            sock.close()
    sys.exit(f"no connection reached garage {wanted}")


def echoes(sock):
    try:
        sock.settimeout(3)
        sock.sendall(b"ping")
        return sock.recv(16) == b"ping"
    except OSError as e:
        return errno.errorcode.get(e.errno, type(e).__name__)


class Waiting:
    """A client that has nothing to send, waiting on SOCK."""

    def __init__(self, sock):
        self.outcome = None
        self.thread = threading.Thread(target=self.wait, args=(sock,))
        self.thread.start()

    def wait(self, sock):
        sock.settimeout(20)
        try:
            self.outcome = "closed" if not sock.recv(16) else "data"
        except OSError as e:
            self.outcome = errno.errorcode.get(e.errno, type(e).__name__)
        self.at = time.monotonic()

    def ended(self, since):
        self.thread.join()
        return self.outcome, round(self.at - since, 3)


def changes(ns, address, wanted, seconds=5):
    """How long until new connections reach exactly the garages WANTED: ten
    in a row that do, counted from the first of them."""
    start = time.monotonic()
    streak, first = 0, None
    while time.monotonic() - start < seconds:
        sock, who, _ = dial(ns, address, timeout=1)
        if sock:
            sock.close()
        if who in wanted:
            streak, first = streak + 1, first or time.monotonic()
            if streak == 10:
                return round(first - start, 3)
        else:
            streak, first = 0, None
    return seconds


def stopped(host, block, address, where):
    """The garage at ADDRESS on HOST, BLOCK its tap's, stops and starts."""
    rule = "network.failure.stopped"
    sock, who, _ = dial("direct1", address)
    check(rule, f"a member of {where} answers at its own address", sock is not None, who)
    host.unplug(block)
    since = time.monotonic()
    outcome = echoes(sock) if sock else who
    took = time.monotonic() - since
    check(rule, "stopped, its connection is reset at the next segment", outcome == "ECONNRESET" and took < 0.5, f"{outcome} {took:.3f} s")
    check(rule, "and a new one is refused at once", *refused("direct1", address))
    host.plug(block, "garage", address)
    took = until("the member answers again", 5, lambda: dial("direct1", address, timeout=1)[0])
    check(rule, "started again, it answers", True, f"{took:.3f} s")


def main():
    parser = argparse.ArgumentParser()
    root = pathlib.Path(__file__).resolve().parent.parent
    parser.add_argument("--mtu", type=int, default=1500)
    parser.add_argument("binary", nargs="?", default=str(root / "target/debug/arsonist"))
    args = parser.parse_args()
    os.environ["PATH"] = "/usr/sbin:/sbin:" + os.environ["PATH"]
    if os.environ.get("MESH_BALANCE_INNER") != "1":
        os.environ["MESH_BALANCE_INNER"] = "1"
        unshare = "unshare --user --map-root-user --net --mount --pid --mount-proc --kill-child=TERM".split()
        os.execvp(unshare[0], [*unshare, sys.executable, *sys.argv])
    with tempfile.TemporaryDirectory(prefix="mesh-balance-") as work:
        test(pathlib.Path(work), os.path.abspath(args.binary), args.mtu)
    print(f"{results['PASS']} passed, {results['FAIL']} failed")
    sys.stdout.flush()
    os._exit(1 if results["FAIL"] else 0)


def test(work, binary, mtu):
    sh(f"""mount -t tmpfs tmpfs /run
        ip link add lan mtu {mtu} type bridge
        ip addr add 192.168.50.254/24 dev lan
        ip link set lan up""")
    hosts = {n: Host(work, binary, n) for n in BLOCKS}
    for n, host in hosts.items():
        sh(f"""ip netns add {host.ns}
            ip link add up{n} mtu {mtu} type veth peer name eth0 mtu {mtu} netns {host.ns}
            ip link set up{n} master lan up
            ip -n {host.ns} link set lo up
            ip -n {host.ns} addr add 192.168.50.{n}/24 dev eth0
            ip -n {host.ns} link set eth0 up
            ip -n {host.ns} route add default via 192.168.50.254""")
        host.configure({})
    ids = {n: host.arsonist("mesh", "init").strip() for n, host in hosts.items()}
    garages = {}
    for n, host in hosts.items():
        host.configure(ids)
        units = [("s3", "garage", GARAGE[n], True, ["s3"])]
        if n == 1:
            targets = ["garage.arson-1", "garage.arson-2"]
            units = [("app", "client", CLIENT, False, ["s3"]), *units, ("peer", "direct", DIRECT, False, targets)]
        host.register(units)
        host.arsonist("stack", "network", "up")
        garages[n] = Garage(host)
    one, two, three = hosts.values()
    s3 = one.name()
    rule = "network.balanced.address"
    check(rule, "each host gives s3 an address of its own block", [h.name() for h in hosts.values()] == ["10.78.0.14", "10.78.0.30", "10.78.0.46"])
    check("network.balanced.choice", "a connection is refused at once with no mesh yet", *refused("client1", s3))
    check("network.balanced.choice", "and so are fifty at once", *refused("client1", s3, 50))

    for host in hosts.values():
        host.start()
    until("every mesh connected", 30, lambda: all(h.connected() == 2 for h in hosts.values()))
    until("the directories handed over", 20, lambda: all(
        len(json.loads((h.stacks / "directory.json").read_text()).get("s3", {})) >= 2 for h in hosts.values()))
    if mtu > 1500:
        until("WireGuard carries every pair", 20, lambda: all(h.links() == {"wireguard"} for h in hosts.values()))
    print(f"      every pair is carried by {', '.join(sorted(map(str, one.links())))}")
    time.sleep(1)  # The last firewall reload that follows a directory change.
    stopped(one, 1, GARAGE[1], "the same host")
    stopped(two, 0, GARAGE[2], "another host")
    # From here every host's stacks lock is another's.
    locks = [open(h.stacks / "stacks.lock", "a") for h in hosts.values()]
    for lock in locks:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)

    rule = "network.balanced.live"
    check(rule, "no member is live before one says so", *refused("client1", s3))
    check("network.balanced.choice", "fifty at once are refused at once", *refused("client1", s3, 50))
    for n in (2, 3):
        garages[n].boot("starting")
    time.sleep(0.5)
    check(rule, "nor while its unit is starting", *refused("client1", s3))
    garages[2].write("live")
    took = changes("client1", s3, {2})
    check("network.balanced.failover", "a member of another host becomes live", took < LIMIT, f"{took} s")
    garages[3].write("live")
    garages[1].boot()
    took = changes("client1", s3, {1})
    check("network.balanced.failover", "a member of this host becomes live", took < LIMIT, f"{took} s")
    until("arson-2 and arson-3 see all three", 5, lambda: all(set(h.members().values()) == {"live"} for h in hosts.values()))

    rule = "network.balanced.choice"
    reached = spread("client1", s3, 40)
    check(rule, "the member on the same host comes first", reached == {1: 40}, reached)
    reached = spread("garage1", s3, 40)
    check(rule, "a listed member reaches the others, never itself", set(reached) == {2, 3}, reached)
    reached = spread("garage2", two.name(), 40)
    check(rule, "so does one on another host", set(reached) == {1, 3}, reached)
    sock, _, seen = dial("client1", s3)
    check(rule, "the member sees the client's own address", seen == CLIENT, seen)
    rule = "network.balanced.link"
    for what, address, port in (("another port of the name", s3, 3901), ("a member's own address", GARAGE[2], PORT)):
        _, error, took = dial("client1", address, port, timeout=1)
        check(rule, f"{what} stays closed", error == "TimeoutError", error)

    # A planned stop of the member on this host.
    busy, idle = hold("client1", s3, 1), hold("client1", s3, 1)
    send_outside_window("client1", busy)
    time.sleep(0.2)
    check("network.balanced.choice", "a segment outside its window ends no connection", echoes(busy) is True, echoes(busy))
    garages[1].write("stopping")
    took = changes("client1", s3, {2, 3})
    check("network.balanced.live", "a stopping member gets no new connection", took < 1.0, f"{took} s, and its supervisor waits 1 s")
    check("network.balanced.lost", "and keeps the ones it has", echoes(busy) is True)
    reached = spread("client1", s3, 60)
    check("network.balanced.choice", "the others share them", set(reached) == {2, 3}, reached)
    waiting = Waiting(idle)
    since = time.monotonic()
    garages[1].exit()
    outcome, took = waiting.ended(since)
    check("network.balanced.lost", "its VM gone, a client that only waits is reset", outcome == "ECONNRESET" and took < LIMIT, f"{outcome} {took} s")
    check("network.balanced.lost", "and one that sends", echoes(busy) in ("ECONNRESET", "EPIPE"), echoes(busy))

    # A member of another host that fails its check, then stops for good.
    busy, idle = hold("client1", s3, 2), hold("client1", s3, 2)
    other = hold("client1", s3, 3)
    garages[2].write("failing")
    took = changes("client1", s3, {3})
    check("network.balanced.failover", "a failing member of another host gets no new connection", took < LIMIT, f"{took} s")
    check("network.balanced.lost", "and keeps the ones it has", echoes(busy) is True)
    garages[2].write("live")
    until("garage 2 is live again", 5, lambda: one.members().get(2) == "live")
    garages[2].unlist()
    until("garage 2 is unfollowed", 5, lambda: "restart it" in one.members().get(2, ""))
    check("network.balanced.status", "one that booted unlisted says so", True, one.members()[2])
    waiting = Waiting(idle)
    since = time.monotonic()
    garages[2].exit()
    outcome, took = waiting.ended(since)
    check("network.balanced.lost", "its VM gone, a client that only waits is reset", outcome == "ECONNRESET" and took < LIMIT, f"{outcome} {took} s")
    check("network.balanced.lost", "a connection to another member goes on", echoes(other) is True)

    # A host that vanishes.
    garages[2].boot()
    until("garage 2 is live again", 5, lambda: one.members().get(2) == "live")
    busy, idle = hold("client1", s3, 3), hold("client1", s3, 3)
    survivor = hold("client1", s3, 2)
    waiting = Waiting(idle)
    # As the two connect, one may already have lost a duplicate connection.
    lost = lambda: (one.dir / "mesh.log").read_text().count("lost arson-3")
    before = lost()
    start = time.monotonic()
    sh("ip link set up3 down")
    until("arson-1 loses arson-3", 20, lambda: lost() > before)
    since = time.monotonic()
    print(f"      arson-1's mesh found arson-3 gone after {since - start:.1f} s")
    took = changes("client1", s3, {2})
    check("network.balanced.failover", "a lost host's member gets no new connection", took < LIMIT, f"{took} s after the mesh lost it")
    outcome, took = waiting.ended(since)
    check("network.balanced.lost", "a client that only waits for it is reset", outcome == "ECONNRESET" and took < LIMIT, f"{outcome} {took} s after the mesh lost it")
    check("network.balanced.lost", "and one that sends", echoes(busy) in ("ECONNRESET", "EPIPE"), echoes(busy))
    check("network.balanced.lost", "a connection to another member goes on", echoes(survivor) is True)
    until("the status names the lost host", 5, lambda: one.members().get(3) == "no path to arson-3")
    text = one.arsonist("mesh", "status")
    shown = re.search(r"\ns3 on network s3: .*\n(  .*\n)+", text)
    print("      " + (shown.group(0).strip() if shown else text).replace("\n", "\n      "))
    ways = one.members()
    expected = {1: "not running", 2: "live", 3: "no path to arson-3"}
    check("network.balanced.status", "status names each member and why it is not live", shown is not None and ways == expected, ways)

    # A mesh that stops in order loses every peer at once.
    waiting = Waiting(survivor)
    since = time.monotonic()
    one.mesh.terminate()
    outcome, took = waiting.ended(since)
    check("network.balanced.lost", "a client is reset when its own mesh stops", outcome == "ECONNRESET" and took < LIMIT, f"{outcome} {took} s")
    # A mesh reads its host's registrations every half minute, and ends only
    # once a read that waits for the lock is done.
    for lock in locks:
        lock.close()
    code = one.mesh.wait(10)
    check("network.balanced.failover", "the mesh ends in order", code == 0, f"exit {code} after {time.monotonic() - since:.2f} s")
    check("network.balanced.choice", "then no member is left", *refused("client1", s3))
    if results["FAIL"]:
        print(one.table())
        for host in hosts.values():
            print(f"--- {host.ns}\n{(host.dir / 'mesh.log').read_text()}")


if __name__ == "__main__":
    main()
