#!/usr/bin/env python3
"""What networks-acceptance.sh reads, measures and sends, run with
python3 -I:

  networks-acceptance.py units DIR NAME...
      Writes each unit NAME of `arsonist install --print` (on stdin) to
      DIR/NAME.
  networks-acceptance.py peer STATUS PEER FIELD
      A field of PEER in a mesh status file, as JSON ("null" if none).
  networks-acceptance.py dropped STATUS PEER REASON
      How many packets the status counts as dropped for REASON, for PEER
      or, with PEER "-", for no peer.
  networks-acceptance.py entry DIRECTORY PEER NETWORK MEMBER
      MEMBER's address and served ports as PEER announced it, or "none".
  networks-acceptance.py resolved DIRECTORY NETWORK MEMBER
      The address a stacks directory resolves MEMBER to, or "none".
  networks-acceptance.py mounts PID PATH...
      For each PATH, "PATH ro" or "PATH rw": how the mount that holds it
      is mounted in PID's mount namespace.
  networks-acceptance.py devices CGROUP PATH...
      Joins CGROUP (a path under /sys/fs/cgroup), then opens each device
      PATH for reading and writing, printing "PATH ok" or "PATH ERRNO".
  networks-acceptance.py flood HOST PORT SECONDS SIZE
      Sends SIZE-byte UDP datagrams to HOST:PORT as fast as it can for
      SECONDS, then prints how many and at what rate.
  networks-acceptance.py sink PORT FILE
      Counts the UDP datagrams and bytes that reach PORT, rewriting FILE
      with "DATAGRAMS BYTES" every 0.2 s.
  networks-acceptance.py tcp-rate HOST PORT SECONDS
  networks-acceptance.py tcp-sink PORT
      Bulk TCP for SECONDS to a tcp-sink, printing the goodput the sink
      reports in Mbit/s.
  networks-acceptance.py stream LABEL RATE PHASES EVENT=EPOCH...
                         [wakes=FILE] [counters=NAME:FILE,...] [sender=FILE]
      From a unit's journal (-o short-unix) on stdin, what the
      mesh-netns-probe.py stream labelled LABEL, sending RATE datagrams a
      second, received in each of PHASES ("NAME=FROM-TO ...", FROM and TO
      events or epochs): for each, "phase NAME: GOT of EXPECTED over S s",
      the share lost, the longest gap, how much was lost in gaps while
      some sleep woke 100 ms late or more, and "every second got some:
      yes" or which seconds got none; then the drop counters that grew in
      it. Then each gap: how long after the last event before it the
      stream saw it end, how late the guests' sleeps (this stream's and,
      from the peer's journal in FILE, its sender's) and the host's (from
      the FILE `wakes` wrote) woke around it, and which drop counters grew
      around it, in the guests and in each host namespace NAME whose FILE
      `counters` wrote.
  networks-acceptance.py wakes FILE
      Sleeps 10 ms at a time, and each second appends "EPOCH MS" to FILE,
      MS the most a sleep overslept in it.
  networks-acceptance.py counters FILE
      Each second appends to FILE a JSON line of this network namespace's
      drop and error counters: each device's, its qdiscs' drops, IP and
      UDP's from /proc/net/snmp, and the softnet backlog's, which are the
      machine's.
"""

import errno
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time


def units(directory, names):
    text = sys.stdin.read()
    parts = re.split(r"^# ([A-Za-z0-9@._:-]+\.(?:service|timer))\n", text, flags=re.M)
    found = dict(zip(parts[1::2], parts[2::2]))
    for name in names:
        if name not in found:
            sys.exit(f"`arsonist install --print` printed no {name}")
        with open(os.path.join(directory, name), "w") as f:
            f.write(found[name].rstrip("\n") + "\n")


def load(path):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def peer_of(status, name):
    return next((p for p in (status or {}).get("peers", []) if p.get("name") == name), None)


def peer(path, name, field):
    print(json.dumps((peer_of(load(path), name) or {}).get(field)))


def dropped(path, name, reason):
    status = load(path) or {}
    counts = status.get("dropped", []) if name == "-" else (peer_of(status, name) or {}).get("dropped", [])
    print(dict(counts).get(reason, 0))


def entry(path, peer_name, network, member):
    try:
        e = load(path)[peer_name]["networks"][network]["members"][member]
        print(e["address"], *e.get("serve", []))
    except (TypeError, KeyError):
        print("none")


def resolved(path, network, member):
    try:
        print(load(path)[network][member])
    except (TypeError, KeyError):
        print("none")


def mounts(pid, paths):
    table = []
    with open(f"/proc/{pid}/mountinfo") as f:
        for line in f:
            fields = line.split()
            table.append((fields[4], fields[5].split(",")))
    for path in paths:
        point, options = max((m for m in table if path == m[0] or path.startswith(m[0].rstrip("/") + "/")),
                             key=lambda m: len(m[0]))
        print(path, "ro" if "ro" in options else "rw", f"(mount {point})")


def devices(cgroup, paths):
    with open(os.path.join(cgroup, "cgroup.procs"), "w") as f:
        f.write(str(os.getpid()))
    for path in paths:
        try:
            os.close(os.open(path, os.O_RDWR))
            print(path, "ok")
        except OSError as e:
            print(path, errno.errorcode.get(e.errno, e.errno))


def flood(host, port, seconds, size):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.connect((host, int(port)))
    payload = b"flood ".ljust(int(size), b"x")
    sent = failed = 0
    start = time.monotonic()
    end = start + float(seconds)
    while time.monotonic() < end:
        for _ in range(256):
            try:
                sock.send(payload)
                sent += 1
            except OSError:
                failed += 1
    took = time.monotonic() - start
    print(f"sent {sent} datagrams of {size} bytes in {took:.1f} s, "
          f"{sent * int(size) * 8 / took / 1e6:.0f} Mbit/s, {failed} refused by the socket")


def sink(port, path):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
    sock.bind(("0.0.0.0", int(port)))
    counts = [0, 0]

    def report():
        while True:
            time.sleep(0.2)
            with open(path + ".tmp", "w") as f:
                f.write(f"{counts[0]} {counts[1]}\n")
            os.replace(path + ".tmp", path)

    threading.Thread(target=report, daemon=True).start()
    while True:
        n = len(sock.recv(65536))
        counts[0] += 1
        counts[1] += n


def tcp_sink(port):
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", int(port)))
    server.listen(4)
    print("listening", flush=True)
    while True:
        conn, _ = server.accept()
        with conn:
            total, start = 0, time.monotonic()
            while True:
                data = conn.recv(1 << 20)
                if not data:
                    break
                if data.endswith(b"\0END"):
                    total += len(data) - 4
                    break
                total += len(data)
            took = time.monotonic() - start
            conn.sendall(f"{total * 8 / took / 1e6:.0f}\n".encode())


def tcp_rate(host, port, seconds):
    sock = socket.create_connection((host, int(port)), timeout=10)
    chunk = b"x" * (1 << 20)
    end = time.monotonic() + float(seconds)
    while time.monotonic() < end:
        sock.sendall(chunk)
    sock.sendall(b"\0END")
    print(sock.recv(64).decode().strip(), "Mbit/s")


def stream_lines(path_or_file, label):
    """(epoch, text) of each line of LABEL's stream in a journal."""
    lines = []
    for line in path_or_file:
        m = re.match(r"^(\d+\.\d+) .*?ACC " + re.escape(label) + r" (.*)$", line.rstrip("\n"))
        if m:
            lines.append((float(m.group(1)), m.group(2)))
    start = next((t for t, text in lines if text == "streaming"), None)
    seconds = {}
    for _, text in lines:
        m = re.match(r"^second (\d+) received (\d+)(.*)$", text)
        if m:
            fields = dict(zip(m.group(3).split()[::2], (int(x) for x in m.group(3).split()[1::2])))
            seconds[int(m.group(1))] = dict(fields, received=int(m.group(2)))
    return start, seconds, lines


def counter_deltas(samples, begin, end):
    """The counters that grew between the last sample at or before BEGIN
    and the first at or after END, as "NAME+N" each."""
    before = [x for x in samples if x["t"] <= begin]
    after = [x for x in samples if x["t"] >= end]
    if not before or not after:
        return []
    a, b = before[-1], after[0]
    grew = []
    for dev, counts in b["dev"].items():
        for key, n in counts.items():
            d = n - a["dev"].get(dev, {}).get(key, n)
            if d > 0:
                grew.append(f"{dev}.{key}+{d}")
    for key, n in b["snmp"].items():
        d = n - a["snmp"].get(key, n)
        if d > 0:
            grew.append(f"{key}+{d}")
    return grew


def stream(label, rate, phases, events):
    """What a `mesh-netns-probe.py stream` run received, by phase. Its lines
    come from the journal (-o short-unix) on stdin, each stamped when the
    host had it."""
    rate = float(rate)
    start, seconds, lines = stream_lines(sys.stdin, label)
    if start is None:
        sys.exit(f"{label} never said it was streaming")
    named = dict(e.split("=", 1) for e in events)
    host, counters, sender = [], {}, (None, {})
    if "wakes" in named:
        with open(named.pop("wakes")) as f:
            host = [tuple(float(x) for x in line.split()) for line in f if line.strip()]
    for spec in filter(None, named.pop("counters", "").split(",")):
        name, path = spec.split(":", 1)
        with open(path) as f:
            counters[name] = [json.loads(line) for line in f if line.strip()]
    if "sender" in named:
        with open(named.pop("sender")) as f:
            peer = re.search(r"ACC (\S+) streaming", f.read())
        if peer:
            with open(f.name) as f:
                sender = stream_lines(f, peer.group(1))[:2]
    gaps = []
    for t, text in lines:
        if text.startswith("gap "):
            first, last = (int(x) for x in text.split()[1].split("-"))
            gaps.append((t, last - first + 1))

    def late_around(t, span):
        """The most any sleep, in either guest or on the host, overslept
        from a second before the gap to its end."""
        own = max((x.get("late", 0) for s, x in seconds.items() if t - span - 1 <= start + s <= t), default=0)
        peer_start, peer_seconds = sender
        theirs = max((x.get("late", 0) for s, x in peer_seconds.items()
                      if peer_start is not None and t - span - 1 <= peer_start + s <= t), default=0)
        woke = max((ms for at, ms in host if t - span - 1 <= at <= t + 1), default=0)
        return own, theirs, woke

    def guest_drops(begin, end):
        grew = []
        for who, (first, secs) in (("receiver", (start, seconds)), ("sender", sender)):
            if first is None:
                continue
            for key in ("udperr", "ethdrop", "backlog"):
                n = sum(x.get(key, 0) for s, x in secs.items() if begin - 1 <= first + s <= end)
                if n:
                    grew.append(f"{who} guest {key}+{n}")
        return grew

    def drops(begin, end):
        grew = guest_drops(begin, end)
        for name, samples in counters.items():
            grew.extend(f"{name} {g}" for g in counter_deltas(samples, begin, end))
        return "; ".join(grew) or "none"

    for phase in phases:
        name, span = phase.split("=", 1)
        begin, end = (float(named.get(x, x)) for x in span.split("-"))
        inside = sorted(s for s in seconds if begin <= start + s and start + s + 1 <= end)
        got = sum(seconds[s]["received"] for s in inside)
        expected = rate * len(inside)
        within = [(t, n) for t, n in gaps if begin <= t <= end + 1]
        longest = max((n for _, n in within), default=0) / rate * 1000
        late_loss = sum(n for t, n in within if max(late_around(t, n / rate)) >= 100)
        empty = [s for s in inside if not seconds[s]["received"]]
        every = "yes" if inside and not empty else "no" + (f" (none in seconds {empty})" if empty else "")
        lost = 100 * (1 - got / expected) if expected else 100
        print(f"phase {name}: {got} of {expected:.0f} over {len(inside)} s, {lost:.1f}% lost, "
              f"longest gap {longest:.0f} ms, {late_loss} lost in gaps with a sleep 100 ms late or more; "
              f"every second got some: {every}")
        print(f"phase {name} drops: {drops(begin, end)}")
    marks = sorted((float(t), name) for name, t in named.items())
    for t, n in gaps:
        before = [m for m in marks if m[0] <= t]
        since = f"{t - before[-1][0]:.1f} s after {before[-1][1]}" if before else "before any event"
        span = n / rate
        own, theirs, woke = late_around(t, span)
        print(f"gap of {n} ({span * 1000:.0f} ms), seen {since}; sleeps woke up to {own} ms late here, "
              f"{theirs} ms at the sender, {woke:.0f} ms on the host; drops: {drops(t - span - 1, t + 1)}")
    for _, text in lines:
        if text.startswith(("sent ", "first ")):
            print(text)


def wakes(path):
    while True:
        worst, second = 0.0, time.time() + 1
        while time.time() < second:
            before = time.monotonic()
            time.sleep(0.01)
            worst = max(worst, time.monotonic() - before - 0.01)
        with open(path, "a") as f:
            f.write(f"{time.time():.3f} {worst * 1000:.0f}\n")


def snmp():
    """IP and UDP's discards and errors, from /proc/net/snmp, and the
    softnet backlog's drops and squeezes, summed over CPUs."""
    wanted = {"Ip": ("InDiscards", "OutDiscards"), "Udp": ("InErrors", "RcvbufErrors", "SndbufErrors")}
    rows = {}
    with open("/proc/net/snmp") as f:
        lines = f.read().splitlines()
    for keys, values in zip(lines[::2], lines[1::2]):
        proto = keys.split(":")[0]
        for key, value in zip(keys.split()[1:], values.split()[1:]):
            if key in wanted.get(proto, ()):
                rows[f"{proto}.{key}"] = int(value)
    with open("/proc/net/softnet_stat") as f:
        cpus = [line.split() for line in f]
    rows["softnet.dropped"] = sum(int(c[1], 16) for c in cpus)
    rows["softnet.squeezed"] = sum(int(c[2], 16) for c in cpus)
    return rows


def counters(path):
    keys = ("rx_dropped", "tx_dropped", "rx_errors", "tx_errors")
    while True:
        line = {"t": round(time.time(), 3), "dev": {}, "snmp": snmp()}
        for dev in sorted(os.listdir("/sys/class/net")):
            try:
                line["dev"][dev] = {k: int(open(f"/sys/class/net/{dev}/statistics/{k}").read()) for k in keys}
            except OSError:
                continue
        try:
            out = subprocess.run(["tc", "-s", "-j", "qdisc", "show"], capture_output=True, text=True).stdout
            for q in json.loads(out or "[]"):
                counts = line["dev"].setdefault(q.get("dev", "?"), {})
                counts["qdisc_drops"] = counts.get("qdisc_drops", 0) + q.get("drops", 0)
        except (OSError, ValueError):
            pass
        with open(path, "a") as f:
            f.write(json.dumps(line) + "\n")
        time.sleep(max(0.0, 1 - (time.time() - line["t"])))


def main():
    command, args = sys.argv[1], sys.argv[2:]
    commands = {
        "counters": lambda: counters(*args),
        "wakes": lambda: wakes(*args),
        "stream": lambda: stream(args[0], args[1], args[2].split(), args[3:]),
        "units": lambda: units(args[0], args[1:]),
        "peer": lambda: peer(*args),
        "dropped": lambda: dropped(*args),
        "entry": lambda: entry(*args),
        "resolved": lambda: resolved(*args),
        "mounts": lambda: mounts(args[0], args[1:]),
        "devices": lambda: devices(args[0], args[1:]),
        "flood": lambda: flood(*args),
        "sink": lambda: sink(*args),
        "tcp-sink": lambda: tcp_sink(*args),
        "tcp-rate": lambda: tcp_rate(*args),
    }
    if command not in commands:
        sys.exit(f"unknown command {command}")
    commands[command]()


if __name__ == "__main__":
    main()
