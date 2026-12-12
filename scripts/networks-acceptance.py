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
"""

import errno
import json
import os
import re
import socket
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


def main():
    command, args = sys.argv[1], sys.argv[2:]
    commands = {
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
